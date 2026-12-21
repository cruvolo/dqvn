// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Black-box tests for the client's callsign signing key store as the
// submission command uses it (gh issue #52): the key for --mycall is read
// from the store, generated and stored on first use, and the same key is used
// every time after that.  The store itself is unit-tested in
// lib/tests/test_callsign_key_store.cpp; what is checked here is the client
// end: which callsign maps to which file, that the file is private, and that
// the signature in the submission document belongs to the stored key.
//
// The tests spawn the built client binary (DQVN_CLIENT_BIN) in a throwaway
// config home, the way client/tests/test_client.cpp does (its harness helpers
// are private to that file, so the few needed here are repeated).

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "test_client_common.h"
#include "test_support.h"

#include <CallsignKeyStore.h>
#include <Util.h>
#include <crypto/KeyPair.h>
#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

using dqvn_test::CommandResult;

// A throwaway config home directory: the client under test resolves its
// configuration directory here instead of the operator's real one, so the key
// store it writes is a directory this test owns and can inspect.
class TempConfigHome
{
public:
    TempConfigHome()
        : dir_("dqvn-client-keys-")
    {
    }

    TempConfigHome(const TempConfigHome&) = delete;
    TempConfigHome& operator=(const TempConfigHome&) = delete;

    std::string path() const { return dir_.path().string(); }

private:
    dqvn_test::TempDir dir_;
};

// Run the client with the given arguments, in `home` as its config home and
// with discovery off: submission --dry-run never needs the network.
CommandResult
run_client(const std::string& home, const std::vector<std::string>& args)
{
    // A test network with detuned hashing costs: these tests are about which
    // key the command selects, not about the Argon2id cost that the library's
    // known-vector test pins.
    const std::string config_path = home + "/test-config.jsonc";
    if (!fs::exists(config_path)) {
        std::ofstream out(config_path);
        out << dqvn_client_test::network_config(
            5, 3, dqvn_client_test::kStandardSalt2026);
    }
    std::vector<std::string> argv;
    argv.push_back(DQVN_CLIENT_BIN);
    argv.push_back("submission");
    // Every run here is offline: these tests are about which key the command
    // selects, not about publishing it, which needs a node.
    argv.push_back("--dry-run");
    argv.push_back("--no-discovery");
    argv.push_back("--quiet");
    argv.push_back("--config");
    argv.push_back(config_path);
    argv.insert(argv.end(), args.begin(), args.end());
    return dqvn_test::run_command(argv, 30000,
                                  {{"DQVN_CONFIG_HOME", home}});
}

// Run the submission command for one callsign against one other station, and return
// the result.  --mycall is what selects the key; nothing else about the QSO
// matters to these tests, except that the two callsigns must differ (a QSO
// against oneself is refused before the key is used).
CommandResult
submit_as(const std::string& home, const std::string& mycall,
          const std::string& theircall)
{
    return run_client(home, {"--mycall", mycall, "--theircall", theircall,
                             "--utctime", "2026-04-10T12:01:00Z",
                             "--band", "20M", "--mode", "SSB"});
}

// Run the callsign-key command in `home`.
CommandResult
run_callsign_key(const std::string& home, const std::vector<std::string>& args)
{
    std::vector<std::string> argv;
    argv.push_back(DQVN_CLIENT_BIN);
    argv.push_back("callsign-key");
    argv.push_back("--quiet");
    argv.insert(argv.end(), args.begin(), args.end());
    return dqvn_test::run_command(argv, 30000,
                                  {{"DQVN_CONFIG_HOME", home}});
}

// The value of a "name: value" line in the callsign-key record printed on
// standard output, or "" when the line is absent.
std::string
record_field(const std::string& out, const std::string& name)
{
    const std::string prefix = name + ": ";
    std::istringstream in(out);
    std::string line;
    while (std::getline(in, line)) {
        if (line.compare(0, prefix.size(), prefix) == 0)
            return line.substr(prefix.size());
    }
    return "";
}

// The callsign key store directory of `home`: what client.callsignKeyDir
// resolves to ("%%CONFIGDIR%%/callsignKeys") when DQVN_CONFIG_HOME is `home`.
fs::path
key_store_dir(const std::string& home)
{
    return fs::path(home) / "dqvn" / "callsignKeys";
}

// The fingerprint the store holds for `callsign` in `home`, read back the way
// the store loads it.
std::string
stored_fingerprint(const std::string& home, const std::string& callsign)
{
    const std::string path =
        (key_store_dir(home) / dqvn::CallsignKeyStore::key_file_name(callsign)).string();
    const std::unique_ptr<dqvn::crypto::KeyPair> key =
        dqvn::crypto::KeyPair::load_private_key_pem(dqvn::read_file(path));
    return key->fingerprint_wire();
}

// The names of the files in the store directory of `home`, sorted.
std::vector<std::string>
key_store_files(const std::string& home)
{
    std::vector<std::string> names;
    for (const fs::directory_entry& entry : fs::directory_iterator(key_store_dir(home)))
        names.push_back(entry.path().filename().string());
    std::sort(names.begin(), names.end());
    return names;
}

// The wire fingerprint of the submission document's callsign key.  Every frame
// of one submission is signed by one key, so they must all name the same one.
std::string
submission_fingerprint(const CommandResult& r)
{
    const nlohmann::json subs = nlohmann::json::parse(r.out);
    CPPUNIT_ASSERT(!subs.empty());
    const std::string fingerprint = subs[0]["publicKeyFingerprint"].get<std::string>();
    for (const auto& sub : subs) {
        CPPUNIT_ASSERT_EQUAL(fingerprint,
                             sub["publicKeyFingerprint"].get<std::string>());
    }
    return fingerprint;
}

} // namespace

// Suite for the key the client selects from its store for --mycall.
class ClientCallsignKeySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientCallsignKeySuite);
    CPPUNIT_TEST(testKeyGeneratedOnFirstUseAndReusedAfterwards);
    CPPUNIT_TEST(testStoredKeySignsTheSubmission);
    CPPUNIT_TEST(testCallsignSeparatorNamesTheKeyFile);
    CPPUNIT_TEST(testEveryCallsignKeepsItsOwnKey);
    CPPUNIT_TEST_SUITE_END();

public:
    void testKeyGeneratedOnFirstUseAndReusedAfterwards();
    void testStoredKeySignsTheSubmission();
    void testCallsignSeparatorNamesTheKeyFile();
    void testEveryCallsignKeepsItsOwnKey();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientCallsignKeySuite);

// No key for the callsign yet: the client generates one, stores it under the
// callsign's name in the configured directory, and uses the same key for every
// run afterwards -- which is the one-key-per-callsign rule the network's
// fingerprint-based trust depends on.
void
ClientCallsignKeySuite::testKeyGeneratedOnFirstUseAndReusedAfterwards()
{
    const TempConfigHome home;
    CPPUNIT_ASSERT(!fs::exists(key_store_dir(home.path())));

    const CommandResult first = submit_as(home.path(), "K1ABC", "W2DEF");
    CPPUNIT_ASSERT_EQUAL_MESSAGE(first.err, 0, first.exit_code);

    // The key was written as a PEM under the callsign's name.
    CPPUNIT_ASSERT(key_store_files(home.path())
                   == std::vector<std::string>{"K1ABC.pem"});
    const std::string path = (key_store_dir(home.path()) / "K1ABC.pem").string();
    std::ifstream in(path, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    CPPUNIT_ASSERT(text.find("-----BEGIN PRIVATE KEY-----") != std::string::npos);

    // The key file is private, and so is the directory that holds it, so
    // another user on the host can neither read the key nor list the callsigns
    // it is held for.
    if (dqvn_test::has_posix_file_modes()) {
        CPPUNIT_ASSERT_EQUAL(0600UL, dqvn_test::file_mode_bits(path));
        CPPUNIT_ASSERT_EQUAL(0700UL, dqvn_test::file_mode_bits(key_store_dir(home.path())));
    }

    // The second run signs with the same key: the fingerprint in the submission
    // document does not change, and no second key appears.
    const CommandResult second = submit_as(home.path(), "K1ABC", "W2DEF");
    CPPUNIT_ASSERT_EQUAL_MESSAGE(second.err, 0, second.exit_code);
    CPPUNIT_ASSERT_EQUAL(submission_fingerprint(first), submission_fingerprint(second));
    CPPUNIT_ASSERT(key_store_files(home.path())
                   == std::vector<std::string>{"K1ABC.pem"});
}

// The signature in the submission belongs to the key the store holds: reading
// the file back the way the store does (the algorithm-agnostic loader) and
// comparing fingerprints is what ties the document to the stored key rather
// than to any key the client happened to generate.
void
ClientCallsignKeySuite::testStoredKeySignsTheSubmission()
{
    const TempConfigHome home;
    const CommandResult r = submit_as(home.path(), "K1ABC", "W2DEF");
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err, 0, r.exit_code);

    const std::string path = (key_store_dir(home.path()) / "K1ABC.pem").string();
    const std::unique_ptr<dqvn::crypto::KeyPair> stored =
        dqvn::crypto::KeyPair::load_private_key_pem(dqvn::read_file(path));
    CPPUNIT_ASSERT_EQUAL(stored->fingerprint_wire(), submission_fingerprint(r));
}

// A callsign that carries '/' is stored under a name that can be a file name:
// the separator becomes '_' and the form the file holds is its extension (W1AW/3
// is the file W1AW_3.pem), and every spelling of the same callsign finds that
// one key.
void
ClientCallsignKeySuite::testCallsignSeparatorNamesTheKeyFile()
{
    const TempConfigHome home;

    const CommandResult first = submit_as(home.path(), "W1AW/3", "W2DEF");
    CPPUNIT_ASSERT_EQUAL_MESSAGE(first.err, 0, first.exit_code);
    CPPUNIT_ASSERT(key_store_files(home.path())
                   == std::vector<std::string>{"W1AW_3.pem"});

    // The same callsign written differently is the same callsign on the wire,
    // so it must be the same key: a second key here would sign submissions the
    // other station cannot check against the key it learned first.
    const CommandResult second = submit_as(home.path(), "w1aw/3", "W2DEF");
    CPPUNIT_ASSERT_EQUAL_MESSAGE(second.err, 0, second.exit_code);
    CPPUNIT_ASSERT_EQUAL(submission_fingerprint(first), submission_fingerprint(second));
    CPPUNIT_ASSERT(key_store_files(home.path())
                   == std::vector<std::string>{"W1AW_3.pem"});
}

// One store holds one key per callsign: a second callsign in the same config
// home gets its own key and its own file.
void
ClientCallsignKeySuite::testEveryCallsignKeepsItsOwnKey()
{
    const TempConfigHome home;

    const CommandResult a = submit_as(home.path(), "K1ABC", "W2DEF");
    const CommandResult b = submit_as(home.path(), "W2DEF", "K1ABC");
    CPPUNIT_ASSERT_EQUAL_MESSAGE(a.err, 0, a.exit_code);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(b.err, 0, b.exit_code);

    CPPUNIT_ASSERT(key_store_files(home.path())
                   == (std::vector<std::string>{"K1ABC.pem", "W2DEF.pem"}));
    CPPUNIT_ASSERT(submission_fingerprint(a) != submission_fingerprint(b));
}

// Suite for the "callsign-key" command: listing the store, showing one key,
// generating a key (and refusing to replace one), and the network-free errors
// of --send.
class ClientCallsignKeyCommandSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientCallsignKeyCommandSuite);
    CPPUNIT_TEST(testGenerateReportsPathAndFingerprint);
    CPPUNIT_TEST(testGenerateRefusesAnExistingKey);
    CPPUNIT_TEST(testListReportsCallsignAndWireFingerprint);
    CPPUNIT_TEST(testShowReportsTheStoredKey);
    CPPUNIT_TEST(testShowAndSendRequireAnExistingKey);
    CPPUNIT_TEST_SUITE_END();

public:
    void testGenerateReportsPathAndFingerprint();
    void testGenerateRefusesAnExistingKey();
    void testListReportsCallsignAndWireFingerprint();
    void testShowReportsTheStoredKey();
    void testShowAndSendRequireAnExistingKey();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientCallsignKeyCommandSuite);

// --generate makes a private key file for the callsign and reports its path and
// wire fingerprint; the file is owner-only, as is the directory holding it.
void
ClientCallsignKeyCommandSuite::testGenerateReportsPathAndFingerprint()
{
    const TempConfigHome home;
    CPPUNIT_ASSERT(!fs::exists(key_store_dir(home.path())));

    const CommandResult r = run_callsign_key(home.path(),
                                             {"--generate", "K1ABC"});
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err, EXIT_SUCCESS, r.exit_code);

    const std::string expected_path =
        (key_store_dir(home.path()) / "K1ABC.pem").string();
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), record_field(r.out, "callsign"));
    CPPUNIT_ASSERT_EQUAL(expected_path, record_field(r.out, "path"));
    CPPUNIT_ASSERT(fs::exists(expected_path));

    const std::string fingerprint = stored_fingerprint(home.path(), "K1ABC");
    CPPUNIT_ASSERT_EQUAL(fingerprint, record_field(r.out, "fingerprint"));
    CPPUNIT_ASSERT(fingerprint.size() == 43);

    const std::string pem = dqvn::read_file(expected_path);
    CPPUNIT_ASSERT(pem.find("-----BEGIN PRIVATE KEY-----") != std::string::npos);

    if (dqvn_test::has_posix_file_modes()) {
        CPPUNIT_ASSERT_EQUAL(0600UL, dqvn_test::file_mode_bits(expected_path));
        CPPUNIT_ASSERT_EQUAL(0700UL,
                             dqvn_test::file_mode_bits(key_store_dir(home.path())));
    }
}

// A second --generate for the same callsign is a fatal error: the existing key
// is left untouched, because a callsign keeps one key.
void
ClientCallsignKeyCommandSuite::testGenerateRefusesAnExistingKey()
{
    const TempConfigHome home;

    const CommandResult first = run_callsign_key(home.path(),
                                                 {"--generate", "K1ABC"});
    CPPUNIT_ASSERT_EQUAL_MESSAGE(first.err, EXIT_SUCCESS, first.exit_code);
    const std::string path = record_field(first.out, "path");
    const std::string fingerprint = record_field(first.out, "fingerprint");
    const std::string contents = dqvn::read_file(path);

    const CommandResult second = run_callsign_key(home.path(),
                                                  {"--generate", "k1abc"});
    CPPUNIT_ASSERT(second.exit_code != EXIT_SUCCESS);
    CPPUNIT_ASSERT_MESSAGE(second.err + second.out,
                           second.err.find("already exists") != std::string::npos);
    CPPUNIT_ASSERT_EQUAL(contents, dqvn::read_file(path));
    CPPUNIT_ASSERT_EQUAL(fingerprint, stored_fingerprint(home.path(), "K1ABC"));
    CPPUNIT_ASSERT(key_store_files(home.path()) == std::vector<std::string>{"K1ABC.pem"});
}

// --list walks the store's .pem files and prints each callsign with its wire
// fingerprint, the base64 form a submission names.  A callsign with '/' is
// reported in its normalized form (the file is W1AW_3.pem).  An absent store is
// an empty list, not an error.
void
ClientCallsignKeyCommandSuite::testListReportsCallsignAndWireFingerprint()
{
    const TempConfigHome home;

    const CommandResult empty = run_callsign_key(home.path(), {"--list"});
    CPPUNIT_ASSERT_EQUAL_MESSAGE(empty.err, EXIT_SUCCESS, empty.exit_code);
    CPPUNIT_ASSERT_EQUAL(std::string(), empty.out);

    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "generate failed",
        EXIT_SUCCESS,
        run_callsign_key(home.path(), {"--generate", "K1ABC"}).exit_code);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "generate failed",
        EXIT_SUCCESS,
        run_callsign_key(home.path(), {"--generate", "w1aw/3"}).exit_code);

    const CommandResult r = run_callsign_key(home.path(), {"--list"});
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err, EXIT_SUCCESS, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(
        "K1ABC " + stored_fingerprint(home.path(), "K1ABC") + "\n"
        + "W1AW/3 " + stored_fingerprint(home.path(), "W1AW/3") + "\n",
        r.out);
    CPPUNIT_ASSERT(key_store_files(home.path())
                   == (std::vector<std::string>{"K1ABC.pem", "W1AW_3.pem"}));

    // --list takes no callsign and no other action.
    const CommandResult bad = run_callsign_key(home.path(), {"--list", "K1ABC"});
    CPPUNIT_ASSERT(bad.exit_code != EXIT_SUCCESS);
}

// --show reports the stored key's path and fingerprint, and accepts any
// spelling of the callsign because it is normalized before the file is named.
void
ClientCallsignKeyCommandSuite::testShowReportsTheStoredKey()
{
    const TempConfigHome home;

    const CommandResult gen = run_callsign_key(home.path(),
                                               {"--generate", "W1AW/3"});
    CPPUNIT_ASSERT_EQUAL_MESSAGE(gen.err, EXIT_SUCCESS, gen.exit_code);
    const std::string fingerprint = record_field(gen.out, "fingerprint");

    const CommandResult show = run_callsign_key(home.path(),
                                                {"--show", "w1aw/3"});
    CPPUNIT_ASSERT_EQUAL_MESSAGE(show.err, EXIT_SUCCESS, show.exit_code);
    CPPUNIT_ASSERT_EQUAL(std::string("W1AW/3"), record_field(show.out, "callsign"));
    CPPUNIT_ASSERT_EQUAL((key_store_dir(home.path()) / "W1AW_3.pem").string(),
                         record_field(show.out, "path"));
    CPPUNIT_ASSERT_EQUAL(fingerprint, record_field(show.out, "fingerprint"));

    // The callsign is positional; the old --callsign option is gone.
    const CommandResult old_option = run_callsign_key(home.path(),
                                                      {"--show", "--callsign", "W1AW/3"});
    CPPUNIT_ASSERT(old_option.exit_code != EXIT_SUCCESS);
}

// --show and --send for a callsign with no key are fatal errors; --send makes
// no network attempt, so a --no-discovery run fails on the missing key.
void
ClientCallsignKeyCommandSuite::testShowAndSendRequireAnExistingKey()
{
    const TempConfigHome home;

    const CommandResult show = run_callsign_key(home.path(),
                                                {"--show", "N0CALL"});
    CPPUNIT_ASSERT(show.exit_code != EXIT_SUCCESS);
    CPPUNIT_ASSERT(show.err.find("no callsign signing key") != std::string::npos);

    const CommandResult send = run_callsign_key(home.path(),
                                                {"--send", "N0CALL", "--no-discovery"});
    CPPUNIT_ASSERT(send.exit_code != EXIT_SUCCESS);
    CPPUNIT_ASSERT(send.err.find("no callsign signing key") != std::string::npos);
    CPPUNIT_ASSERT(send.err.find("run --generate first") != std::string::npos);
}
