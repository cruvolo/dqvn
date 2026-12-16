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
#include <string>
#include <vector>

#include "test_support.h"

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
    std::vector<std::string> argv;
    argv.push_back(DQVN_CLIENT_BIN);
    argv.push_back("submission");
    // Every run here is offline: these tests are about which key the command
    // selects, not about publishing it, which needs a node.
    argv.push_back("--dry-run");
    argv.push_back("--no-discovery");
    argv.push_back("--quiet");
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

// The callsign key store directory of `home`: what client.callsignKeyDir
// resolves to ("%%CONFIGDIR%%/callsignKeys") when DQVN_CONFIG_HOME is `home`.
fs::path
key_store_dir(const std::string& home)
{
    return fs::path(home) / "dqvn" / "callsignKeys";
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
