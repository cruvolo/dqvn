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
// planted in a throwaway config home's callsign key store, which is the key
// store the client reads and writes (see TempKeyHome), so a run needs no
// checked-in fixtures and signs with a known key.  The child client is expected
// to find libdqvn.so through the LD_LIBRARY_PATH the build framework sets for
// the test process; the spawned child inherits it.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "test_support.h"

#include <Base64.h>
#include <CallsignKeyStore.h>
#include <Identity.h>
#include <Message.h>
#include <Platform.h>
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

// Prints the harness self-test's platform diagnostics; defined in
// test_harness_selftest.cpp.  main() calls it before any suite runs so the
// facts land at the top of the log even when the functional tests fail.
void harness_print_diagnostics();

namespace
{

// The result of running a command (exit code plus captured stdout/stderr)
// from the shared test-support library.
using dqvn_test::CommandResult;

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
    return dqvn_test::run_command(argv, 30000, env);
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

// The callsign key store directory inside a config home: what the client
// resolves client.callsignKeyDir to ("%%CONFIGDIR%%/callsignKeys") when it runs
// with DQVN_CONFIG_HOME set to `home`.
std::filesystem::path
key_store_dir(const std::string& home)
{
    return std::filesystem::path(home) / "dqvn" / "callsignKeys";
}

// Store `keypair` as the callsign signing key for `callsign` in `home`'s key
// store, written the way the store itself writes one: a PKCS#8 private key PEM,
// owner-only through the platform's atomic write.  A test that needs the
// command to sign with a fixed key -- a golden value, a two-sided match, two
// runs compared with each other -- seeds the key this way, which is what the
// client's key store replaced the removed --keyfile option with.
void
seed_callsign_key(const std::string& home, const std::string& callsign,
                  const dqvn::crypto::Ed25519KeyPair& keypair)
{
    const std::string name = dqvn::CallsignKeyStore::key_file_name(callsign);
    dqvn::Platform::instance().write_file_atomic(
        (key_store_dir(home) / name).string(), keypair.private_key_pem());
}

// A throwaway config home that already holds a callsign signing key for
// `callsign`, so a run of the client in it signs with that key rather than
// generating one: the deterministic counterpart of the removed --keyfile
// option, and the directory the test can then inspect for what the client
// wrote.
class TempKeyHome
{
public:
    TempKeyHome(const std::string& callsign,
                const dqvn::crypto::Ed25519KeyPair& keypair)
        : dir_("dqvn-client-test-home-")
    {
        seed_callsign_key(path(), callsign, keypair);
    }

    TempKeyHome(const TempKeyHome&) = delete;
    TempKeyHome& operator=(const TempKeyHome&) = delete;

    std::string path() const { return dir_.path().string(); }

private:
    dqvn_test::TempDir dir_;
};

// A throwaway configuration file with the given contents; removed on
// destruction.  Every test runs the client against its own config home (see
// TempConfigHome), so this is the file a --config option points at, not a
// stand-in for a real one.
class TempConfigFile
{
public:
    explicit TempConfigFile(const std::string& contents)
    {
        static unsigned int counter = 0;
        path_ = std::filesystem::temp_directory_path() /
                ("dqvn-client-test-config-" + std::to_string(dqvn_test::process_id()) + "-" +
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
// config home here instead of the real one.  TempDir gives a unique directory
// and removes it on destruction.
class TempConfigHome
{
public:
    TempConfigHome()
        : dir_("dqvn-client-test-home-")
    {
    }

    TempConfigHome(const TempConfigHome&) = delete;
    TempConfigHome& operator=(const TempConfigHome&) = delete;

    std::string path() const { return dir_.path().string(); }

private:
    dqvn_test::TempDir dir_;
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
// three flat qsoSubmission_v1 payloads (one per timestamp bucket), each with a URL-safe
// base64 matchHash, an AES payload of the form iv:ciphertext:tag, a keypart,
// the Ed25519 signature, and the callsign signing key's wire fingerprint.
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
        CPPUNIT_ASSERT(sub.contains("revision"));
        CPPUNIT_ASSERT_EQUAL(0, sub["revision"].get<int>());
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

        // The callsign key travels in a separate callsignSigningKey_v1
        // message; the submission names it by the URL-safe base64 fingerprint
        // of its public key (43 chars for a 32-byte SHA-256 digest).
        CPPUNIT_ASSERT(sub.contains("publicKeyFingerprint"));
        CPPUNIT_ASSERT(is_base64url(sub["publicKeyFingerprint"].get<std::string>()));
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(43),
                             sub["publicKeyFingerprint"].get<std::string>().size());
    }
}

// The canonical QSO used by the golden-values test: a fixed key, fixed
// callsigns, band, mode, time, and awards.  matchHash, keypart, signature, and
// publicKey are all deterministic for a given QSO and key, so the exact bytes
// can be checked against captured values.  The client signs with the key the
// config home holds for --mycall, so the caller is a TempKeyHome.
void
run_canonical_submissions(const std::string& home, CommandResult& result)
{
    result = run_client_in_config_home(home, {
        "test-submission",
        "--no-discovery",
        "--quiet",
        "--mycall", "K1ABC",
        "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z",
        "--band", "20M",
        "--mode", "SSB",
        "--awards", R"({"state":"CT"})",
    });
}

// The standard 2026 ratchet salt, the one the shipped default config's "test"
// network carries, so a config file using it and the build's own default
// config (the one a run without --config uses, written into its fresh config
// home on first run) produce the same hashes for the same bucket geometry.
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
                                "--mode", "--band", "--awards"}) {
            CPPUNIT_ASSERT_MESSAGE(std::string("help omits ") + opt,
                                   contains(r.out, opt));
        }
        // The signing key is no longer an option: it comes from the client's
        // callsign key store for --mycall, and the help says so.
        CPPUNIT_ASSERT(!contains(r.out, "--keyfile"));
        CPPUNIT_ASSERT(contains(r.out, "callsignKeys"));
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
    CPPUNIT_TEST(testKeyFileIsNotAnOption);
    CPPUNIT_TEST(testBadAwardsJson);
    CPPUNIT_TEST(testKeyFileThatIsNotAKey);
    CPPUNIT_TEST(testRawKeyBytesAreNotAKey);
    CPPUNIT_TEST(testCallsignWithoutCallsignCharacters);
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
        // Omit --theircall; every QSO field except --awards is required.  The
        // key store is not consulted before the fields are checked, so no key
        // is needed for this failure.
        const CommandResult r = run_client({
            "test-submission",
            "--no-discovery",
            "--mycall", "K1ABC",
            "--utctime", "2026-04-10T12:01:00Z",
            "--mode", "SSB",
            "--band", "20m",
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

    void testKeyFileIsNotAnOption()
    {
        // The --keyfile option is gone: the key comes from the callsign key
        // store for --mycall, and naming a key file is now an unknown option
        // rather than a silently ignored one.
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
        CPPUNIT_ASSERT(contains(r.err, "--keyfile"));
    }

    void testBadAwardsJson()
    {
        const CommandResult r = run_client({
            "test-submission",
            "--no-discovery",
            "--mycall", "K1ABC",
            "--theircall", "W2DEF",
            "--utctime", "2026-04-10T12:01:00Z",
            "--mode", "SSB",
            "--band", "20m",
            "--awards", "not json at all",
        });
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "[fatal] error:"));
        CPPUNIT_ASSERT(contains(r.out, "not valid JSON"));
    }

    void testKeyFileThatIsNotAKey()
    {
        // A file at the callsign's key path that is not a key is reported, never
        // quietly replaced by a freshly generated key: replacing it would
        // abandon the key already published for that callsign.
        const TempConfigHome home;
        const dqvn::CallsignKeyStore store(key_store_dir(home.path()).string());
        dqvn::Platform::instance().write_file_atomic(store.key_path("K1ABC"),
                                                     "this is not a key\n");
        const CommandResult r = run_client_in_config_home(home.path(), {
            "test-submission",
            "--no-discovery",
            "--mycall", "K1ABC",
            "--theircall", "W2DEF",
            "--utctime", "2026-04-10T12:01:00Z",
            "--mode", "SSB",
            "--band", "20m",
        });
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "[fatal] error:"));
        CPPUNIT_ASSERT(contains(r.out, "cannot load the callsign signing key"));
    }

    void testRawKeyBytesAreNotAKey()
    {
        // The removed --keyfile option took the raw 32 bytes the POC writes;
        // the key store holds PEM.  A file in the old form is refused rather
        // than signed with, so a key carried over by hand is rewritten as PEM
        // by the operator instead of being read as if it were one.
        const TempConfigHome home;
        const dqvn::CallsignKeyStore store(key_store_dir(home.path()).string());
        dqvn::Platform::instance().write_file_atomic(store.key_path("K1ABC"),
                                                     std::string(32, '\x42'));
        const CommandResult r = run_client_in_config_home(home.path(), {
            "test-submission",
            "--no-discovery",
            "--mycall", "K1ABC",
            "--theircall", "W2DEF",
            "--utctime", "2026-04-10T12:01:00Z",
            "--mode", "SSB",
            "--band", "20m",
        });
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "[fatal] error:"));
        CPPUNIT_ASSERT(contains(r.out, "cannot load the callsign signing key"));
    }

    void testCallsignWithoutCallsignCharacters()
    {
        // "--mycall !!!" names no callsign at all, so there is no name a key
        // could be stored under; the command says which option is at fault
        // rather than failing later with a submission for a nameless callsign.
        const CommandResult r = run_client({
            "test-submission",
            "--no-discovery",
            "--mycall", "!!!",
            "--theircall", "W2DEF",
            "--utctime", "2026-04-10T12:01:00Z",
            "--mode", "SSB",
            "--band", "20m",
        });
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "[fatal] error:"));
        CPPUNIT_ASSERT(contains(r.out, "holds no callsign character"));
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
        const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
        const CommandResult r = run_client_in_config_home(home.path(), {
            "test-submission",
            "--no-discovery",
            "--quiet",
            "--mycall", "K1ABC",
            "--theircall", "W2DEF",
            "--utctime", "2026-04-10T12:01:00Z",
            "--mode", "SSB",
            "--band", "20m",
            "--awards", R"({"state":"CT"})",
        });
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(r.err.empty());
        const nlohmann::json sub = nlohmann::json::parse(r.out);
        check_submission_shape(sub);
    }

    void testDeterministicHashesRotatingPayload()
    {
        // Both runs use one config home, so both sign with the key stored in
        // it: the same key across runs is what makes the deterministic fields
        // comparable at all.
        const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
        CommandResult r1;
        CommandResult r2;
        run_canonical_submissions(home.path(), r1);
        run_canonical_submissions(home.path(), r2);
        CPPUNIT_ASSERT_EQUAL(0, r1.exit_code);
        CPPUNIT_ASSERT_EQUAL(0, r2.exit_code);

        const nlohmann::json a = nlohmann::json::parse(r1.out);
        const nlohmann::json b = nlohmann::json::parse(r2.out);
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), a.size());
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), b.size());

        // matchHash, keypart, signature, and the key fingerprint are
        // deterministic.
        for (size_t i = 0; i < 3; ++i) {
            CPPUNIT_ASSERT_EQUAL(a[i]["signature"], b[i]["signature"]);
            CPPUNIT_ASSERT_EQUAL(a[i]["publicKeyFingerprint"],
                                 b[i]["publicKeyFingerprint"]);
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
        // submissions must share a matchHash: that collision is the match.  Each
        // station runs in its own config home, so each signs with the key its
        // own store holds.
        const TempKeyHome home_a("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
        const TempKeyHome home_b("W2DEF", dqvn::crypto::Ed25519KeyPair::generate());

        const CommandResult side_a = run_client_in_config_home(home_a.path(), {
            "test-submission",
            "--no-discovery",
            "--quiet",
            "--mycall", "K1ABC",
            "--theircall", "W2DEF",
            "--utctime", "2026-04-10T12:01:00Z",
            "--band", "20M",
            "--mode", "SSB",
            "--awards", R"({"state":"CT"})",
        });
        const CommandResult side_b = run_client_in_config_home(home_b.path(), {
            "test-submission",
            "--no-discovery",
            "--quiet",
            "--mycall", "W2DEF",
            "--theircall", "K1ABC",
            "--utctime", "2026-04-10 12:06:00",
            "--band", "20m",
            "--mode", "usb",
            "--awards", R"({"state":"NY"})",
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

        // The keys are different, so each side's keypart, signature, and key
        // fingerprint differ; only the hashes collide.
        CPPUNIT_ASSERT(sub_a[0]["signature"] != sub_b[0]["signature"]);
        CPPUNIT_ASSERT(sub_a[0]["publicKeyFingerprint"]
                       != sub_b[0]["publicKeyFingerprint"]);
    }

    void testGoldenValues()
    {
        // A fixed key (bytes 0..31) makes the deterministic fields checkable
        // against captured values; change any of the inputs above and these
        // asserts fail, which is exactly what the golden test is for.
        const TempKeyHome home("K1ABC",
            dqvn::crypto::Ed25519KeyPair(dqvn::Bytes::from_hex(
                "000102030405060708090a0b0c0d0e0f"
                "101112131415161718191a1b1c1d1e1f")));
        CommandResult r;
        run_canonical_submissions(home.path(), r);
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(r.err, r.err.empty());
        const nlohmann::json subs = nlohmann::json::parse(r.out);
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), subs.size());
        const nlohmann::json& sub = subs[0];

        // Golden values captured from a clean build.  matchHash is the Argon2id of
        // the DQ15 eight-field match string
        // "K1ABC|W2DEF|20m||SSB|||<bucket>" (call1|call2|band1|band2|mode1|mode2|sat|
        // bucket_timestamp); keypart and signature derive from that and the
        // fixed key.  Any change to normalization, the match-string format,
        // hashing, or signing flips these and fails the test.
        CPPUNIT_ASSERT_EQUAL(
            std::string("pEox-1IYHKgio1rEYUOWxosEyvxh3EWvHxC8gMpy7AU"),
            sub["matchHash"].get<std::string>());
        CPPUNIT_ASSERT_EQUAL(
            std::string("s6-TwIRHiJRYJrsLNtZxOG_HDcbdNhp1PCkLhVolQZ4"),
            sub["keypart"].get<std::string>());
        CPPUNIT_ASSERT_EQUAL(
            std::string("_vFKQrHOS7c3HErfKDUzojqwqGZstOJfLd4dDbjjjaQ3G_XX17TrIsZ2EakFSbdZ7PAFwUL0R6G7S9YB77GhBA"),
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
        // The failure is the empty peer cache this run started with: the
        // pre-init diagnostic says so, and no subscribe was reached (a
        // subscribe needs the connection the missing peers denied).
        CPPUNIT_ASSERT(contains(r.err, "Loaded 0 cached peers, 0 for network \"test\""));
        CPPUNIT_ASSERT(!contains(r.out, "subscribeReq_v1 sent"));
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
        const TempConfigHome home;
        const CommandResult r = run_client_in_config_home(
            home.path(),
            {"test-connection", "--config", cfg.path() });
        // Both seeds refuse the connection, so the run ends on the exhausted
        // peer set rather than on a crash or a signal: the code and the
        // failure the client reports are pinned.
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "test-connection: failed: no peers to try"));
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
// stderr), and the default configuration is created on first run in whichever
// config home the client was given (exercised implicitly by every run without
// --config, each of which gets its own throwaway home).  The version command
// is network-free and ignores the configuration entirely, so these tests run
// through test-submission, which does load it.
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
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    const CommandResult r = run_client_in_config_home(home.path(), {
        "test-submission",
        "--config", cfg.path(),
        "--no-discovery",
        "--mycall", "K1ABC",
        "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z",
        "--band", "20M",
        "--mode", "SSB",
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
// compares the result against a run with no --config (which uses the default
// configuration the client writes into its own config home: 5-minute,
// 3-bucket, standard salts).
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
    const TempKeyHome key_home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    const CommandResult r = run_client_in_config_home(key_home.path(), {
        "test-submission", "--no-discovery", "--quiet",
        "--config", cfg.path(),
        "--mycall", "K1ABC", "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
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
    const TempKeyHome key_home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    CommandResult def;
    run_canonical_submissions(key_home.path(), def);
    CPPUNIT_ASSERT_EQUAL(0, def.exit_code);
    const nlohmann::json sub_default = nlohmann::json::parse(def.out);

    const TempConfigFile cfg(network_config(10, 3, kStandardSalt2026));
    const CommandResult r = run_client_in_config_home(key_home.path(), {
        "test-submission", "--no-discovery", "--quiet",
        "--config", cfg.path(),
        "--mycall", "K1ABC", "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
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
    const TempKeyHome key_home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    CommandResult def;
    run_canonical_submissions(key_home.path(), def);
    CPPUNIT_ASSERT_EQUAL(0, def.exit_code);
    const nlohmann::json sub_default = nlohmann::json::parse(def.out);

    const TempConfigFile cfg(network_config(5, 3, "SALT_LTE_2026_AAAAAAAAAAAAAAAAAA"));
    const CommandResult r = run_client_in_config_home(key_home.path(), {
        "test-submission", "--no-discovery", "--quiet",
        "--config", cfg.path(),
        "--mycall", "K1ABC", "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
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
    const TempKeyHome key_home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    const CommandResult r = run_client_in_config_home(key_home.path(), {
        "test-submission", "--no-discovery", "--quiet",
        "--config", cfg.path(),
        "--mycall", "K1ABC", "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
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
    const TempKeyHome key_home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    const CommandResult r = run_client_in_config_home(key_home.path(), {
        "test-submission", "--no-discovery", "--quiet",
        "--config", cfg.path(),
        "--mycall", "K1ABC", "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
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
    const TempConfigHome home;
    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-submission", "--no-discovery", "--quiet",
         "--mycall", "K1ABC", "--theircall", "W2DEF",
         "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB"});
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
    const TempConfigHome home;
    const std::string config_path = home.path() + "/dqvn/config.jsonc";

    // First run: generates identity
    {
        const CommandResult r = run_client_in_config_home(
            home.path(),
            {"test-submission", "--no-discovery", "--quiet",
             "--mycall", "K1ABC", "--theircall", "W2DEF",
             "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB"});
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
             "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    }
    const std::string raw2 = read_file(config_path);
    const nlohmann::json cfg2 = nlohmann::json::parse(raw2);
    CPPUNIT_ASSERT_EQUAL(first_id, cfg2["client"]["clientId"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(first_key, cfg2["client"]["clientKeyPair"].get<std::string>());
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
    CPPUNIT_TEST(testSubscribeRespOutcomeReportedByClient);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSubscribeReqAddressedToConnectedNode();
    void testSubscribeRespOutcomeReportedByClient();
};

CPPUNIT_TEST_SUITE_REGISTRATION(SubscribeSuite);

namespace
{

// The fake node's side of the SubscribeSuite handshake: greet the client with
// a nodeHello_v1 whose network parameters match the ones the client's
// configuration advertises, then read frames until the subscribeReq_v1 arrives
// (the client sends its clientHello and a discovery request first), capturing
// the request's destination and decoded payload.  When `confirm` is not empty
// the node then answers with a subscribeResp_v1 carrying exactly those
// patterns, so a test can drive the client's own handling of the response.
void
serve_subscribe_request(dqvn_test::TcpListener& listener,
                        const std::string& fake_node_id,
                        uint16_t fake_port,
                        const dqvn::crypto::Ed25519KeyPair& kp,
                        std::atomic<bool>& subscribe_seen,
                        std::string& subscribe_dest,
                        std::string& subscribe_payload_json,
                        const std::vector<std::string>& confirm)
{
    using namespace dqvn;

    if (!listener.accept_one(10000))
        return;

    ComponentState server_state(fake_node_id);
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(kp));
    auto nh = std::make_unique<NodeHelloPayload>();
    nh->id = fake_node_id;
    nh->userAgent = "fake-node";
    nh->publicKey = kp.public_key_pem();
    nh->publicKeyFingerprint = kp.fingerprint_wire();
    nh->listeningOn.push_back("127.0.0.1:" + std::to_string(fake_port));
    nh->networkParams = nlohmann::json::object();
    nh->networkParams["name"] = "test";
    nh->networkParams["bucketSize_min"] = 5;
    nh->networkParams["numBuckets"] = 3;
    // A nodeHello_v1 must carry at least one hash profile, and the client
    // compares it with its own network, so this is network_config()'s 2026
    // profile: a peer with an empty set is refused as a bad payload.
    nlohmann::json profile;
    profile["first_year"] = 0;
    profile["last_year"] = 2026;
    profile["algorithm"] = "argon2id";
    profile["params"] = {{"version", "1.3"},
                         {"iterations", 2},
                         {"memory_mib", 512},
                         {"parallelism", 4},
                         {"salt", kStandardSalt2026}};
    nh->networkParams["hashProfiles"] = nlohmann::json::array({profile});

    Message msg(std::move(nh), server_state, "*", dqvn::now() + 30);
    listener.send_all(msg.serialize());

    for (int i = 0; i < 8; ++i) {
        const std::optional<std::string> line = listener.try_recv_line(5000);
        if (!line)
            break;
        try {
            const Message m = Message::deserialize(*line);
            if (m.header().msgType == "subscribeReq_v1") {
                subscribe_dest = m.header().dest;
                const std::vector<uint8_t> raw =
                    Base64::decode(m.header().payload);
                subscribe_payload_json = Bytes::to_string(raw);
                subscribe_seen.store(true);

                // Answer, when the test asks for it.  The response names no
                // request it answers, so the client can only judge it against
                // what it asked for, which is the comparison under test.
                if (!confirm.empty()) {
                    auto resp = std::make_unique<SubscribeRespPayload>();
                    resp->callsigns = confirm;
                    Message response(std::move(resp), server_state,
                                     m.header().src, dqvn::now() + 30);
                    listener.send_all(response.serialize());
                }
                break;
            }
        } catch (...) {
            // Ignore a frame that does not parse.
        }
    }
    listener.close_connection();
}

} // namespace

// Point a client's peer cache at a fake node listening on `port`, so
// test-connection reaches it instead of the network's real seeds.
void
seed_loopback_peer(const TempConfigHome& home, uint16_t port)
{
    std::filesystem::create_directories(home.path() + "/dqvn");
    std::ofstream cache(home.path() + "/dqvn/peer-cache.json");
    cache << "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
          << port << " } ] }\n";
}

void
SubscribeSuite::testSubscribeReqAddressedToConnectedNode()
{
    using namespace dqvn;

    // --- Fake node: listen on a loopback port the kernel picks ---
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();

    const std::string fake_node_id = "N_fakenode";
    auto kp = dqvn::crypto::Ed25519KeyPair::generate();

    std::atomic<bool> subscribe_seen(false);
    std::string subscribe_dest;
    std::string subscribe_payload_json;

    // No response: this test is about the request.
    const std::vector<std::string> confirm;

    std::thread server(serve_subscribe_request,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(kp),
                       std::ref(subscribe_seen),
                       std::ref(subscribe_dest),
                       std::ref(subscribe_payload_json),
                       std::cref(confirm));

    // --- Point the client at the fake node and run it ---
    const TempConfigHome home;
    seed_loopback_peer(home, fake_port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--subscribe", "K2CR"});

    server.join();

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

void
SubscribeSuite::testSubscribeRespOutcomeReportedByClient()
{
    using namespace dqvn;

    // The response half of the exchange is the client's own state rather than
    // the connection's (gh issue #36, T43): the client remembers what its
    // request asked for, compares the response against it, and reports what the
    // node did not confirm.  The node here confirms only the callsign itself,
    // not its three glob variants.
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();

    const std::string fake_node_id = "N_fakenode";
    auto kp = dqvn::crypto::Ed25519KeyPair::generate();

    std::atomic<bool> subscribe_seen(false);
    std::string subscribe_dest;
    std::string subscribe_payload_json;

    const std::vector<std::string> confirm{"K2CR"};

    std::thread server(serve_subscribe_request,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(kp),
                       std::ref(subscribe_seen),
                       std::ref(subscribe_dest),
                       std::ref(subscribe_payload_json),
                       std::cref(confirm));

    const TempConfigHome home;
    seed_loopback_peer(home, fake_port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--subscribe", "K2CR"});

    server.join();

    CPPUNIT_ASSERT_MESSAGE("the client did not connect and subscribe",
                           subscribe_seen.load());
    CPPUNIT_ASSERT_EQUAL(0, r.exit_code);

    // The client's own handling of the response, not the manager's: the
    // response is reported, and the three unconfirmed patterns are named.
    CPPUNIT_ASSERT_MESSAGE("the client must report the response it received",
                           contains(r.out, "inbound subscribeResp_v1"));
    CPPUNIT_ASSERT_MESSAGE("the unconfirmed patterns must be reported",
                           contains(r.out, "did not confirm 3 requested pattern(s)"));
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

// ---------------------------------------------------------------------------
// "show-peers" command
// ---------------------------------------------------------------------------

namespace
{

// The bucket geometry and hash profile the show-peers tests configure.  A node
// validates a peer's hello networkParams against its own configured profile --
// the network name, the bucket size and count, and each overlapping hash
// profile's algorithm and parameters -- so a fake node has to advertise exactly
// what the test's configuration holds.  One set of values is written two ways
// below: as the configuration file the client loads, and as the networkParams
// JSON the fake node sends.
constexpr int kShowPeersBucketSizeMin = 5;
constexpr int kShowPeersNumBuckets = 3;

// The networkParams a node on that network advertises in its nodeHello_v1.
nlohmann::json
show_peers_node_params()
{
    nlohmann::json params;
    params["name"] = "test";
    params["bucketSize_min"] = kShowPeersBucketSizeMin;
    params["numBuckets"] = kShowPeersNumBuckets;
    params["hashProfiles"] = nlohmann::json::array();
    params["hashProfiles"].push_back({
        {"first_year", 0},
        {"last_year", 2026},
        {"algorithm", "argon2id"},
        {"params",
         {{"version", "1.3"},
          {"iterations", 2},
          {"memory_mib", 512},
          {"parallelism", 4},
          {"salt", kStandardSalt2026}}},
    });
    return params;
}

// The configuration file the show-peers tests run the client against: the
// "test" network with the geometry above, `port` as its default node port, and
// the peer discovery settings given.  There is no IRC block, so a discovery run
// does not try to reach a server: an empty peerDiscoveryDNS seeds nothing, and
// the absent IRC settings are reported and skipped.
std::string
show_peers_config(int port,
                  const std::string& peer_discovery_dns = std::string(),
                  const std::vector<std::string>& fallback_seeds = {})
{
    nlohmann::json profile = show_peers_node_params();
    profile["defaultNodePort"] = port;
    if (!peer_discovery_dns.empty())
        profile["peerDiscoveryDNS"] = peer_discovery_dns;
    if (!fallback_seeds.empty())
        profile["fallbackSeeds"] = fallback_seeds;

    nlohmann::json doc;
    doc["network"] = "test";
    doc["networks"] = nlohmann::json::array({profile});
    return doc.dump(2) + "\n";
}

// Write a peer cache into the config home at `home_path`, the file the client
// loads at startup (config_directory()/peer-cache.json).
void
write_peer_cache(const std::string& home_path, const std::string& contents)
{
    std::filesystem::create_directories(home_path + "/dqvn");
    std::ofstream cache(home_path + "/dqvn/peer-cache.json");
    cache << contents;
}

// The peer cache entry naming one address:port, as the client's cache file
// spells it.
std::string
peer_cache_entry(const std::string& address, uint16_t port)
{
    return "{ \"test\": [ { \"address\": \"" + address + "\", \"port\": "
           + std::to_string(port) + " } ] }\n";
}

// The entry in a show-peers JSON report whose `field` is `value`.  A report is
// looked up by a value a test can name -- the peer's id, say -- rather than by
// position, so a test does not depend on the order peers are reported in.
nlohmann::json
find_report_entry(const nlohmann::json& report, const std::string& field,
                  const nlohmann::json& value)
{
    CPPUNIT_ASSERT(report.is_array());
    for (const nlohmann::json& entry : report) {
        if (entry.contains(field) && entry[field] == value)
            return entry;
    }
    CPPUNIT_FAIL("no report entry with " + field + " = " + value.dump());
    return nlohmann::json();  // unreachable: CPPUNIT_FAIL throws
}

// The id the fake node below presents, so a test can name the entry the client
// reports for the node it dialed.
constexpr const char* kFakeNodeId = "N_fakenode1";

// A node that plays one client the way a real node does: it speaks first with
// its nodeHello_v1, reads the clientHello_v1, answers the
// nodeDiscoveryReq_v1 with the peers it was given, and holds the connection
// until the client hangs up.  A client under test reaches it through the peer
// cache entry the test writes, so a whole show-peers run -- dial, request,
// response, report -- happens against it with no network in sight.  With
// `answer` false it stops after the handshake instead, saying nothing at all:
// the node that accepts a connection and then never replies.
class FakeNode
{
public:
    // Serve `peers` from a loopback listener on `port` -- 0 for a port the
    // kernel chooses, or a port of the caller's below the ephemeral range, so
    // this peer is tried before one on an ephemeral port (see the sweep tests).
    // `network_params` is what the client validates the hello against, so it
    // must match the configuration that client loads (see
    // show_peers_node_params).
    // `id` is the node identity this fake presents.  Two fake nodes in one
    // test need different ids: the client pins an identity's key on first use,
    // so the same id from two keypairs is refused as a mismatch.
    FakeNode(const std::vector<dqvn::NodeInfo>& peers,
             const nlohmann::json& network_params,
             bool answer = true,
             uint16_t port = 0,
             const std::string& id = kFakeNodeId)
        : listener_(AF_INET, port)
        , state_(id)
        , network_params_(network_params)
        , answer_(answer)
    {
        state_.set_keypair(std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate()));
        thread_ = std::thread([this, peers]() { serve(peers); });
    }

    // Joining in the destructor keeps a failed assertion -- which unwinds past
    // the test's own join -- from running into std::thread's terminate.
    ~FakeNode() { join(); }

    FakeNode(const FakeNode&) = delete;
    FakeNode& operator=(const FakeNode&) = delete;

    // The port the listener bound, which is the address:port a test seeds the
    // client's peer cache with.
    uint16_t port() const { return listener_.port(); }

    // Wait for the serving thread to end.  It ends when the client closes the
    // connection, or when no client appears within its timeout, so it cannot
    // outlive a run that failed early.  A test calls this before reading what
    // the node saw.
    void join()
    {
        if (thread_.joinable())
            thread_.join();
    }

    // True when the request the client sent was a nodeDiscoveryReq_v1.
    bool saw_discovery_request() const { return saw_discovery_request_; }

    // The id the client presented in its hello, empty when no client connected.
    std::string client_id() const { return client_id_; }

private:
    void serve(std::vector<dqvn::NodeInfo> peers);

    // Long enough that a client which is going to connect has connected, short
    // enough that a test which never gets one still finishes.
    static constexpr int kTimeoutMs = 15000;

    dqvn_test::TcpListener listener_;
    dqvn::ComponentState state_;
    nlohmann::json network_params_;
    bool answer_ = true;
    bool saw_discovery_request_ = false;
    std::string client_id_;
    std::thread thread_;
};

void
FakeNode::serve(std::vector<dqvn::NodeInfo> peers)
{
    // Every step is best-effort: a client that never connects, or that hangs up
    // early, is an outcome the test reads from the client's own output rather
    // than an error to report from here.
    try {
        if (!listener_.accept_one(kTimeoutMs))
            return;

        // The node speaks first.  Its hello carries the identity the client
        // learns for the address it dialed and the parameters it validates.
        auto hello = std::make_unique<dqvn::NodeHelloPayload>();
        hello->id = state_.id();
        hello->userAgent = "dqvn-client-test-fake-node";
        hello->publicKey = state_.keypair()->public_key_pem();
        hello->publicKeyFingerprint = state_.keypair()->fingerprint_wire();
        hello->listeningOn.push_back("127.0.0.1:"
                                     + std::to_string(listener_.port()));
        hello->networkParams = network_params_;

        // serialize() already ends the frame with a newline.
        dqvn::Message hello_msg(std::move(hello), state_, "*", dqvn::now() + 30);
        listener_.send_all(hello_msg.serialize());

        // The client answers with its own hello, then asks for peers.
        const dqvn::Message client_hello =
            dqvn::Message::deserialize(listener_.recv_line(kTimeoutMs));
        client_id_ = client_hello.header().src;

        const dqvn::Message request =
            dqvn::Message::deserialize(listener_.recv_line(kTimeoutMs));
        saw_discovery_request_ = request.header().msgType == "nodeDiscoveryReq_v1";

        // A node that was asked to say nothing answers nothing; it holds the
        // connection the client gave it until the client gives up on it.
        if (!answer_)
            listener_.try_recv_line(kTimeoutMs);

        auto resp = std::make_unique<dqvn::NodeDiscoveryRespPayload>();
        resp->nodes = std::move(peers);
        dqvn::Message resp_msg(std::move(resp), state_, client_id_,
                               dqvn::now() + 30);
        listener_.send_all(resp_msg.serialize());

        // Hold the connection until the client says goodbye and closes it.
        listener_.try_recv_line(kTimeoutMs);
    } catch (const std::exception&) {
        // Reported through the client's output, as described above.
    }
    listener_.close();
}

} // namespace

// Suite for the show-peers command: its usage surface, the output modes, the
// peers it reports and where it says each was learned.  Every test runs the
// client binary against a private config home and a peer cache the test writes,
// so what the command reports is exactly what the test put there.
class ShowPeersSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ShowPeersSuite);
    CPPUNIT_TEST(testUsageListsTheCommandAndItsOptions);
    CPPUNIT_TEST(testJsonAndTableAreMutuallyExclusive);
    CPPUNIT_TEST(testForeignOptionRejected);
    CPPUNIT_TEST(testEmptyCacheReportsEmptyJson);
    CPPUNIT_TEST(testCachePeersReportedInJson);
    CPPUNIT_TEST(testTableReportsTheSamePeers);
    CPPUNIT_TEST(testDiscoverySourcesReported);
    CPPUNIT_TEST(testUnreachableNodeStillReportsCachePeers);
    CPPUNIT_TEST(testSweepsToTheNextPeerWhenOneRefuses);
    CPPUNIT_TEST(testSweepsPastAPeerThatSaysNothing);
    CPPUNIT_TEST(testNodeReportedPeersLearnFromTheNode);
    CPPUNIT_TEST_SUITE_END();

public:
    void testUsageListsTheCommandAndItsOptions();
    void testJsonAndTableAreMutuallyExclusive();
    void testForeignOptionRejected();
    void testEmptyCacheReportsEmptyJson();
    void testCachePeersReportedInJson();
    void testTableReportsTheSamePeers();
    void testDiscoverySourcesReported();
    void testUnreachableNodeStillReportsCachePeers();
    void testSweepsToTheNextPeerWhenOneRefuses();
    void testSweepsPastAPeerThatSaysNothing();
    void testNodeReportedPeersLearnFromTheNode();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ShowPeersSuite);

void
ShowPeersSuite::testUsageListsTheCommandAndItsOptions()
{
    // The global usage names the command, and the command's own usage names the
    // two output-mode options.
    const CommandResult global = run_client({"--help"});
    CPPUNIT_ASSERT_EQUAL(0, global.exit_code);
    CPPUNIT_ASSERT(contains(global.out, "show-peers"));

    const CommandResult own = run_client({"show-peers", "--help"});
    CPPUNIT_ASSERT_EQUAL(0, own.exit_code);
    CPPUNIT_ASSERT(contains(own.out, "Usage: dqvn-client show-peers"));
    CPPUNIT_ASSERT(contains(own.out, "--json"));
    CPPUNIT_ASSERT(contains(own.out, "--table"));
    // The report goes to stdout and the log to stderr, so that piped output is
    // the report alone.
    CPPUNIT_ASSERT(contains(own.out, "standard output"));
    CPPUNIT_ASSERT(contains(own.out, "standard error"));
}

void
ShowPeersSuite::testJsonAndTableAreMutuallyExclusive()
{
    // Both options ask for a different report of the same peers, so asking for
    // both is a mistake rather than something to resolve silently.
    const CommandResult r =
        run_client({"show-peers", "--no-discovery", "--json", "--table"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "cannot use --json and --table options together"));
    // Nothing was reported and no peer was looked for.
    CPPUNIT_ASSERT(r.out.empty());
}

void
ShowPeersSuite::testForeignOptionRejected()
{
    // --discovery belongs to test-connection; a show-peers run always runs
    // discovery unless --no-discovery says otherwise.
    const CommandResult r = run_client({"show-peers", "--discovery"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err,
                            "option --discovery is not valid for the \"show-peers\" command"));
}

void
ShowPeersSuite::testEmptyCacheReportsEmptyJson()
{
    // Nothing is known and nothing can be discovered offline: the report is an
    // empty array, and the exit status says no node was reached.  A run whose
    // stdout is not a terminal -- here, the pipe the test captures it through --
    // reports JSON without being asked to.
    const CommandResult r = run_client({"show-peers", "--no-discovery"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(std::string("[]\n"), r.out);
    CPPUNIT_ASSERT(contains(r.err, "no peer to ask for the peers it knows"));
    CPPUNIT_ASSERT(contains(r.err, "incomplete report"));
}

void
ShowPeersSuite::testCachePeersReportedInJson()
{
    // Everything the report says about a peer comes from the cache: its
    // address and port, its id when one is known, whether a key is cached for
    // it, whether a connection to it ever succeeded, and the source it was
    // loaded from.
    const TempConfigHome home;
    write_peer_cache(home.path(),
        "{ \"test\": [\n"
        "  { \"address\": \"127.0.0.1\", \"port\": 16240, \"connectSuccessCount\": 2,\n"
        "    \"id\": \"N_seen1\",\n"
        "    \"pubkey\": \"-----BEGIN PUBLIC KEY-----\\nAAAA\\n-----END PUBLIC KEY-----\\n\" },\n"
        "  { \"address\": \"::1\", \"port\": 16241, \"connectSuccessCount\": 0,\n"
        "    \"pubkey\": \"-----BEGIN PUBLIC KEY-----\\nBBBB\\n-----END PUBLIC KEY-----\\n\" },\n"
        "  { \"address\": null, \"port\": null, \"id\": \"N_noaddress1\", \"pubkey\": null }\n"
        "] }\n");

    const CommandResult r = run_client_in_config_home(
        home.path(), {"show-peers", "--no-discovery"});
    // No peer answers on those ports, so no node was reached; the report of
    // what is known locally is still complete enough to check.
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);

    const nlohmann::json report = nlohmann::json::parse(r.out);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), report.size());

    // A peer with an identity, a key and a successful connection behind it.
    const nlohmann::json seen = find_report_entry(report, "id", "N_seen1");
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"), seen["ip"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(16240, seen["port"].get<int>());
    CPPUNIT_ASSERT_EQUAL(std::string("cache"), seen["source"].get<std::string>());
    CPPUNIT_ASSERT(seen["hasKey"].get<bool>());
    CPPUNIT_ASSERT(seen["success"].get<bool>());

    // An IPv6 peer whose identity has not been learned: the fields that are not
    // known are null, and the id is one of them.
    const nlohmann::json anonymous =
        find_report_entry(report, "ip", "::1");
    CPPUNIT_ASSERT_EQUAL(16241, anonymous["port"].get<int>());
    CPPUNIT_ASSERT(anonymous["id"].is_null());
    CPPUNIT_ASSERT(anonymous["hasKey"].get<bool>());
    CPPUNIT_ASSERT(!anonymous["success"].get<bool>());
    CPPUNIT_ASSERT_EQUAL(std::string("cache"), anonymous["source"].get<std::string>());

    // An identity-only record: a node the cache knows by id with no address to
    // reach it at yet.  Its address fields are null.
    const nlohmann::json no_address =
        find_report_entry(report, "id", "N_noaddress1");
    CPPUNIT_ASSERT(no_address["ip"].is_null());
    CPPUNIT_ASSERT(no_address["port"].is_null());
    CPPUNIT_ASSERT(!no_address["hasKey"].get<bool>());
    CPPUNIT_ASSERT_EQUAL(std::string("cache"), no_address["source"].get<std::string>());

    // The report's field names are the ones a consumer is promised.
    for (const nlohmann::json& entry : report) {
        CPPUNIT_ASSERT_EQUAL(std::size_t(6), entry.size());
        for (const char* field : {"ip", "port", "id", "source", "hasKey", "success"})
            CPPUNIT_ASSERT_MESSAGE(std::string("field ") + field + " is missing",
                                   entry.contains(field));
    }
}

void
ShowPeersSuite::testTableReportsTheSamePeers()
{
    // The table is the same report in columns, with the values a terminal can
    // read at a glance: "yes"/"no" for the booleans and "-" for a value that is
    // not known.
    const TempConfigHome home;
    write_peer_cache(home.path(),
        "{ \"test\": [\n"
        "  { \"address\": \"127.0.0.1\", \"port\": 16240, \"connectSuccessCount\": 1,\n"
        "    \"id\": \"N_seen1\",\n"
        "    \"pubkey\": \"-----BEGIN PUBLIC KEY-----\\nAAAA\\n-----END PUBLIC KEY-----\\n\" },\n"
        "  { \"address\": \"::1\", \"port\": 16241,\n"
        "    \"pubkey\": \"-----BEGIN PUBLIC KEY-----\\nBBBB\\n-----END PUBLIC KEY-----\\n\" },\n"
        "  { \"address\": null, \"port\": null, \"id\": \"N_noaddr1\", \"pubkey\": null }\n"
        "] }\n");

    const CommandResult r = run_client_in_config_home(
        home.path(), {"show-peers", "--no-discovery", "--table"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);

    // The whole table, as the columns and their widths add up: each column is
    // as wide as its widest cell.
    const std::string expected =
        "+-----------+-------+-----------+--------+--------+---------+\n"
        "| IP        | PORT  | ID        | SOURCE | HASKEY | SUCCESS |\n"
        "+-----------+-------+-----------+--------+--------+---------+\n"
        "| 127.0.0.1 | 16240 | N_seen1   | cache  | yes    | yes     |\n"
        "| ::1       | 16241 | -         | cache  | yes    | no      |\n"
        "| -         | -     | N_noaddr1 | cache  | no     | no      |\n"
        "+-----------+-------+-----------+--------+--------+---------+\n";
    CPPUNIT_ASSERT_EQUAL(expected, r.out);
}

void
ShowPeersSuite::testDiscoverySourcesReported()
{
    // A discovery run labels each peer with the source that produced it.  The
    // peers here come from the two sources that need no server: a DNS name that
    // is a numeric literal (so it resolves with no network round trip) and a
    // fallback seed from the configuration.  The profile has no IRC block, so
    // no IRC client is started and the run stays offline.
    const TempConfigFile cfg(
        show_peers_config(16232, "127.0.0.1", {"127.0.0.1:16233"}));
    const TempConfigHome home;
    const CommandResult r = run_client_in_config_home(
        home.path(), {"show-peers", "--config", cfg.path()});

    // Neither peer answers (the default node port is one nothing listens on),
    // so no node was reached.
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);

    const nlohmann::json report = nlohmann::json::parse(r.out);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), report.size());

    const nlohmann::json dns = find_report_entry(report, "port", 16232);
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"), dns["ip"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("dns"), dns["source"].get<std::string>());
    CPPUNIT_ASSERT(!dns["hasKey"].get<bool>());

    const nlohmann::json fallback = find_report_entry(report, "port", 16233);
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"), fallback["ip"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("fallback"), fallback["source"].get<std::string>());

    // The discovered peers are persisted to the isolated peer cache, as the
    // other commands' discovery is.
    std::ifstream in(home.path() + "/dqvn/peer-cache.json");
    std::ostringstream contents;
    contents << in.rdbuf();
    CPPUNIT_ASSERT(contains(contents.str(), "16232"));
    CPPUNIT_ASSERT(contains(contents.str(), "16233"));
}

void
ShowPeersSuite::testUnreachableNodeStillReportsCachePeers()
{
    // A node that cannot be reached is a missing source, not a failed command:
    // the peers known locally are still reported, and the exit status says the
    // report is short of whatever that node knows.
    const TempConfigHome home;
    // A port on which nothing listens, so the dial is refused at once.
    write_peer_cache(home.path(), peer_cache_entry("127.0.0.1", 16239));

    const CommandResult r =
        run_client_in_config_home(home.path(), {"show-peers", "--no-discovery"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "show-peers: trying 127.0.0.1:16239"));
    CPPUNIT_ASSERT(contains(r.err, "no node answered after 1 peer"));
    CPPUNIT_ASSERT(contains(r.err, "incomplete report"));

    const nlohmann::json report = nlohmann::json::parse(r.out);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), report.size());
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"), report[0]["ip"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(16239, report[0]["port"].get<int>());
    CPPUNIT_ASSERT_EQUAL(std::string("cache"), report[0]["source"].get<std::string>());
    // The attempt failed, so no successful connection is recorded.
    CPPUNIT_ASSERT(!report[0]["success"].get<bool>());
}

void
ShowPeersSuite::testSweepsToTheNextPeerWhenOneRefuses()
{
    // A peer that cannot be connected to does not end the run: the next cached
    // peer is tried, and the run reports what that one says.  The first peer
    // here is a port nothing listens on -- below the ephemeral range, so the
    // manager's own candidate order puts it first -- and the second is a node
    // that answers.
    FakeNode node({}, show_peers_node_params());

    const TempConfigFile cfg(show_peers_config(16234));
    const TempConfigHome home;
    write_peer_cache(home.path(),
        "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": 16239 },\n"
        "            { \"address\": \"127.0.0.1\", \"port\": "
            + std::to_string(node.port()) + " } ] }\n");

    const CommandResult r = run_client_in_config_home(
        home.path(), {"show-peers", "--no-discovery", "--config", cfg.path()});

    // The second peer answered, so the exchange completed.
    CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    CPPUNIT_ASSERT(!contains(r.err, "incomplete report"));

    // Both peers were tried, in that order.
    const std::string refused = "show-peers: trying 127.0.0.1:16239";
    const std::string answered = "show-peers: trying 127.0.0.1:"
                                 + std::to_string(node.port());
    CPPUNIT_ASSERT(contains(r.err, refused));
    CPPUNIT_ASSERT(contains(r.err, answered));
    CPPUNIT_ASSERT_MESSAGE("the refused peer was not tried first",
                           r.err.find(refused) < r.err.find(answered));

    // The peer that answered is reported with the connection it just made.
    const nlohmann::json dialed =
        find_report_entry(nlohmann::json::parse(r.out), "id", kFakeNodeId);
    CPPUNIT_ASSERT_EQUAL(std::string("cache"), dialed["source"].get<std::string>());
    CPPUNIT_ASSERT(dialed["success"].get<bool>());

    node.join();
}

void
ShowPeersSuite::testSweepsPastAPeerThatSaysNothing()
{
    // A peer that accepts the connection, completes the handshake and then
    // never answers is given its own time and then left for the next peer: a
    // node that is up but wedged must not cost the whole run.  The silent peer
    // is bound below the ephemeral range so the manager's candidate order puts
    // it first, and the node behind it answers.
    FakeNode silent({}, show_peers_node_params(), false, 16235, "N_silent1");
    FakeNode node({}, show_peers_node_params());

    const TempConfigFile cfg(show_peers_config(16234));
    const TempConfigHome home;
    write_peer_cache(home.path(),
        "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": 16235 },\n"
        "            { \"address\": \"127.0.0.1\", \"port\": "
            + std::to_string(node.port()) + " } ] }\n");

    const CommandResult r = run_client_in_config_home(
        home.path(), {"show-peers", "--no-discovery", "--config", cfg.path()});

    CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    CPPUNIT_ASSERT(!contains(r.err, "incomplete report"));

    // The silent peer was waited on and then dropped, and the peer behind it
    // was tried and answered.
    CPPUNIT_ASSERT(contains(r.err, "show-peers: trying 127.0.0.1:16235"));
    CPPUNIT_ASSERT(contains(r.err, "show-peers: no answer from 127.0.0.1:16235"));
    CPPUNIT_ASSERT(contains(r.err, "show-peers: trying 127.0.0.1:"
                                   + std::to_string(node.port())));

    // The silent peer's handshake completed, so the client did connect to it.
    CPPUNIT_ASSERT(contains(r.err, "show-peers: connected to"));

    // The peer that answered is the one the report names as a node source after
    // the sweep, and the run reports it with the connection it just made.
    const nlohmann::json dialed =
        find_report_entry(nlohmann::json::parse(r.out), "id", kFakeNodeId);
    CPPUNIT_ASSERT_EQUAL(std::string("cache"), dialed["source"].get<std::string>());
    CPPUNIT_ASSERT(dialed["success"].get<bool>());

    node.join();
    silent.join();
    CPPUNIT_ASSERT(silent.saw_discovery_request());
}

void
ShowPeersSuite::testNodeReportedPeersLearnFromTheNode()
{
    // The whole run against a node: the client dials it from the peer cache,
    // asks it for the peers it knows, and reports the peers in that answer as
    // learned from the node -- while the node it dialed keeps the source it was
    // cached under and gains the record of the connection that just succeeded.
    const uint16_t advertised_port = dqvn_test::pick_free_port();
    dqvn::NodeInfo advertised;
    advertised.id = "N_advpeer1";
    advertised.userAgent = "advertised-agent";
    advertised.publicKey =
        dqvn::crypto::Ed25519KeyPair::generate().public_key_pem();
    advertised.publicKeyFingerprint =
        dqvn::crypto::KeyPair::load_public_key_pem(advertised.publicKey)
            ->fingerprint_wire();
    advertised.listeningOn.push_back("127.0.0.1:"
                                     + std::to_string(advertised_port));

    FakeNode node({advertised}, show_peers_node_params());

    const TempConfigFile cfg(show_peers_config(16234));
    const TempConfigHome home;
    write_peer_cache(home.path(), peer_cache_entry("127.0.0.1", node.port()));

    const CommandResult r = run_client_in_config_home(
        home.path(), {"show-peers", "--no-discovery", "--config", cfg.path()});

    // The exchange completed, so the report is not short of anything.
    CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "show-peers: connected to"));
    CPPUNIT_ASSERT(contains(r.err, "nodeDiscoveryReq_v1 sent to"));
    CPPUNIT_ASSERT(!contains(r.err, "incomplete report"));

    const nlohmann::json report = nlohmann::json::parse(r.out);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), report.size());

    const nlohmann::json dialed = find_report_entry(report, "id", kFakeNodeId);
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"), dialed["ip"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(node.port()), dialed["port"].get<int>());
    CPPUNIT_ASSERT_EQUAL(std::string("cache"), dialed["source"].get<std::string>());
    // The node's key was learned from its hello, and the connection to it
    // succeeded, so both flags are set.
    CPPUNIT_ASSERT(dialed["hasKey"].get<bool>());
    CPPUNIT_ASSERT(dialed["success"].get<bool>());

    const nlohmann::json learned = find_report_entry(report, "id", "N_advpeer1");
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"), learned["ip"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(advertised_port),
                         learned["port"].get<int>());
    CPPUNIT_ASSERT_EQUAL(std::string("node"), learned["source"].get<std::string>());
    CPPUNIT_ASSERT(learned["hasKey"].get<bool>());
    CPPUNIT_ASSERT(!learned["success"].get<bool>());

    // The node saw exactly the exchange the report claims: a client hello, then
    // a discovery request.
    node.join();
    CPPUNIT_ASSERT(node.saw_discovery_request());
    CPPUNIT_ASSERT_EQUAL(std::string("C_"), node.client_id().substr(0, 2));
}

// Report each test's outcome on stdout as it runs: the test's duration in
// seconds (three decimals, right-aligned on the decimal point), its
// PASS/FAIL/SKIP status, and the test name.  Detailed failure diagnostics are
// printed at the end by the CompilerOutputter.  Mirrors the library's test
// suite so the two share output conventions.
class VerboseProgressListener : public CppUnit::TestListener
{
public:
    VerboseProgressListener()
        : color_(dqvn::Platform::instance().stdout_is_terminal())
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

        // A skip means the host could not exercise the test, so it is reported
        // separately and does not count as a failure.  A recorded failure
        // outranks it.  The take runs even when the test failed, so the state
        // cannot leak into the next test.
        std::string skip_reason;
        const bool skipped = dqvn_test::take_skip_reason(skip_reason) && !failed_;
        if (skipped)
            ++skipped_;

        // Standard Linux ANSI escapes: 31 = red, 32 = green, 33 = yellow,
        // 0 = reset.
        const char* status;
        if (failed_)
            status = color_ ? "\033[31;1mFAIL\033[0m" : "FAIL";
        else if (skipped)
            status = color_ ? "\033[33;1mSKIP\033[0m" : "SKIP";
        else
            status = color_ ? "\033[32;1mPASS\033[0m" : "PASS";

        // The duration column is 7 wide: three decimals plus three integer
        // digits ("999.999"), which is past any test's runtime, so every line's
        // decimal point lines up.  A local stream carries the fixed-point
        // formatting so it does not linger on std::cout for later output.
        std::ostringstream duration;
        duration << std::fixed << std::setprecision(3) << std::setw(7) << seconds;

        std::cout << '[' << status << "] " << duration.str() << 's'
                  << ' ' << test->getName();
        if (skipped && !skip_reason.empty())
            std::cout << " (" << skip_reason << ')';
        std::cout << std::endl;
    }

    std::size_t skipped() const
    {
        return skipped_;
    }

private:
    bool failed_ = false;
    bool color_ = false;
    std::size_t skipped_ = 0;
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

    // Print the harness self-test's platform facts before any suite runs, so a
    // CI log records them even when the functional tests fail for reasons those
    // facts explain.  Defined in test_harness_selftest.cpp.
    harness_print_diagnostics();

    suite->run(&controller);

    CppUnit::CompilerOutputter outputter(&result, std::cerr);
    outputter.write();

    if (listener.skipped() > 0) {
        std::cout << "Skipped " << listener.skipped()
                  << " test(s) (see [SKIP] lines)" << std::endl;
    }

    // The registry hands back a freshly built composite suite that owns every
    // test suite, test caller, and fixture beneath it.  It must be destroyed
    // only after the outputter has read the results, which hold pointers into
    // those tests.  Leaking it leaks the whole tree.
    delete suite;

    return result.wasSuccessful() ? 0 : 1;
}
