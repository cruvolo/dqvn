// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::CallsignKeyStore (lib/src/CallsignKeyStore.cpp, folded
// into libdqvn.so), the client's per-callsign signing key store: one P-384
// private key PEM per callsign, in the directory the configuration names by
// client.callsignKeyDir.
//
// The properties the client depends on are pinned here: the callsign-to-file
// name transform (and that it cannot collide), one key per callsign that is
// kept across uses and spellings, generation on first use, and the privacy of
// both the key files and the directory that holds them.  Every test uses an
// explicit directory inside a dqvn_test::TempDir, so no test reads or writes
// the operator's real configuration directory.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "CallsignKeyStore.h"
#include "Platform.h"
#include "Qso.h"
#include "crypto/P384KeyPair.h"
#include "crypto/RsaKeyPair.h"
#include "p384_key_fixtures.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{
    // Write `text` to `path` verbatim, without the platform's atomic
    // owner-only write, so a test can plant a file the store has to react to
    // (one that is not a PEM, one anyone can read).
    void
    write_text(const fs::path& path, const std::string& text)
    {
        std::ofstream out(path);
        out << text;
    }

    std::string
    read_text(const fs::path& path)
    {
        std::ifstream in(path);
        return std::string((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    }

    // Two keys are the same key when both halves match.  The comparison is an
    // assertion rather than CPPUNIT_ASSERT_EQUAL because a raw key is a byte
    // vector, which cppunit cannot render into its failure message.
    void
    assert_same_key(const dqvn::crypto::KeyPair& expected,
                    const dqvn::crypto::KeyPair& actual)
    {
        CPPUNIT_ASSERT(expected.public_key() == actual.public_key());
        CPPUNIT_ASSERT(expected.private_key() == actual.private_key());
    }
}

class CallsignKeyStoreSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(CallsignKeyStoreSuite);
    CPPUNIT_TEST(testKeyFileNameTransform);
    CPPUNIT_TEST(testKeyFileNameRejectsUnusableCallsign);
    CPPUNIT_TEST(testKeyPathUsesTheStoreDirectory);
    CPPUNIT_TEST(testEmptyDirectoryRejected);
    CPPUNIT_TEST(testDefaultDirectoryIsCallsignKeys);
    CPPUNIT_TEST(testGeneratesOnFirstUseAndKeepsIt);
    CPPUNIT_TEST(testOneKeyForEverySpellingOfACallsign);
    CPPUNIT_TEST(testFindOnAnEmptyStoreDoesNotCreateIt);
    CPPUNIT_TEST(testStoredKeyIsTheOneGenerated);
    CPPUNIT_TEST(testKeyFileIsPrivateWithPrivateDirectory);
    CPPUNIT_TEST(testPrivateDirectoryTightensAnExistingOpenOne);
    CPPUNIT_TEST(testFileThatIsNotAPemThrows);
    CPPUNIT_TEST(testPublicKeyPemIsNotAccepted);
    CPPUNIT_TEST(testRsaPrivateKeyIsNotACallsignKey);
    CPPUNIT_TEST(testFindPublicPemAndLegacyRefusal);
    CPPUNIT_TEST(testReadableKeyFileIsTightened);
    CPPUNIT_TEST(testUnreadableKeyFileThrows);
    CPPUNIT_TEST_SUITE_END();

public:
    void testKeyFileNameTransform();
    void testKeyFileNameRejectsUnusableCallsign();
    void testKeyPathUsesTheStoreDirectory();
    void testEmptyDirectoryRejected();
    void testDefaultDirectoryIsCallsignKeys();
    void testGeneratesOnFirstUseAndKeepsIt();
    void testOneKeyForEverySpellingOfACallsign();
    void testFindOnAnEmptyStoreDoesNotCreateIt();
    void testStoredKeyIsTheOneGenerated();
    void testKeyFileIsPrivateWithPrivateDirectory();
    void testPrivateDirectoryTightensAnExistingOpenOne();
    void testFileThatIsNotAPemThrows();
    void testPublicKeyPemIsNotAccepted();
    void testRsaPrivateKeyIsNotACallsignKey();
    void testFindPublicPemAndLegacyRefusal();
    void testReadableKeyFileIsTightened();
    void testUnreadableKeyFileThrows();
};

CPPUNIT_TEST_SUITE_REGISTRATION(CallsignKeyStoreSuite);

// The file name rule of the issue that asked for the store: '/' becomes '_' and
// the form the file holds is its extension, so "W1AW/3" is stored as
// "W1AW_3.pem".  The transform is applied to the normalized callsign, so it is
// also the rule that makes every spelling of one callsign name the same file --
// and the one that makes the names of two different callsigns different, which
// is what the file-count assertion below checks.
void
CallsignKeyStoreSuite::testKeyFileNameTransform()
{
    CPPUNIT_ASSERT_EQUAL(std::string("W1AW_3.pem"),
                         dqvn::CallsignKeyStore::key_file_name("W1AW/3"));
    CPPUNIT_ASSERT_EQUAL(std::string("W1AW_3.pem"),
                         dqvn::CallsignKeyStore::key_file_name("w1aw/3"));
    CPPUNIT_ASSERT_EQUAL(std::string("W1AW_3.pem"),
                         dqvn::CallsignKeyStore::key_file_name(" W1AW/3 "));
    // Several separators, a prefix separator, and a suffix separator.
    CPPUNIT_ASSERT_EQUAL(std::string("KP4_K2CR_P.pem"),
                         dqvn::CallsignKeyStore::key_file_name("KP4/K2CR/P"));
    CPPUNIT_ASSERT_EQUAL(std::string("_K2CR.pem"),
                         dqvn::CallsignKeyStore::key_file_name("/K2CR"));
    // A hyphen is a callsign character and stays one.
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR-9.pem"),
                         dqvn::CallsignKeyStore::key_file_name("K2CR-9"));
    // The result is never the empty string, and never holds a separator: a
    // name that did would escape the store directory.
    const std::string name = dqvn::CallsignKeyStore::key_file_name("KP4/K2CR/P");
    CPPUNIT_ASSERT(name.find('/') == std::string::npos);
    CPPUNIT_ASSERT_EQUAL(name, fs::path(name).filename().string());
}

void
CallsignKeyStoreSuite::testKeyFileNameRejectsUnusableCallsign()
{
    // Nothing to name: an empty argument, and punctuation that normalization
    // drops entirely.  A key stored under a name derived from either would be
    // found again by no callsign at all.
    CPPUNIT_ASSERT_THROW(dqvn::CallsignKeyStore::key_file_name(""),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::CallsignKeyStore::key_file_name("@!"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::CallsignKeyStore::key_file_name("  "),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::CallsignKeyStore::key_file_name("\xc3\xa9"),
                         std::invalid_argument);

    // The normalized callsign may not exceed the protocol callsign length;
    // otherwise an overlong wire or CLI value would become an overlong file
    // name (gh issue #119).
    const std::string at_limit = "K1" + std::string(62, 'A');
    const std::string over_limit = "K1" + std::string(63, 'A');
    CPPUNIT_ASSERT_EQUAL(at_limit + ".pem",
                         dqvn::CallsignKeyStore::key_file_name(at_limit));
    CPPUNIT_ASSERT_THROW(dqvn::CallsignKeyStore::key_file_name(over_limit),
                         std::invalid_argument);
    const std::string slashed = std::string(20000, 'A') + "/1";
    CPPUNIT_ASSERT_THROW(dqvn::CallsignKeyStore::key_file_name(slashed),
                         std::invalid_argument);
}

void
CallsignKeyStoreSuite::testKeyPathUsesTheStoreDirectory()
{
    const dqvn::CallsignKeyStore store("/srv/keys");
    CPPUNIT_ASSERT_EQUAL(std::string("/srv/keys"), store.directory());
    CPPUNIT_ASSERT_EQUAL((fs::path("/srv/keys") / "W1AW_3.pem").string(),
                         store.key_path("W1AW/3"));
    CPPUNIT_ASSERT_THROW(store.key_path("@"), std::invalid_argument);
}

void
CallsignKeyStoreSuite::testEmptyDirectoryRejected()
{
    // An empty directory would put keys in the working directory.
    CPPUNIT_ASSERT_THROW(dqvn::CallsignKeyStore(""), std::invalid_argument);
}

void
CallsignKeyStoreSuite::testDefaultDirectoryIsCallsignKeys()
{
    // The default is the directory client.callsignKeyDir names by default, so
    // a client that uses the configuration's value and one that uses this
    // default agree on where the keys are.
    CPPUNIT_ASSERT_EQUAL(
        (fs::path(dqvn::Platform::instance().config_directory()) / "callsignKeys").string(),
        dqvn::CallsignKeyStore::default_directory());
}

void
CallsignKeyStoreSuite::testGeneratesOnFirstUseAndKeepsIt()
{
    dqvn_test::TempDir scratch("dqvn-keys-");
    const dqvn::CallsignKeyStore store((scratch.path() / "keys").string());

    CPPUNIT_ASSERT(!store.has("K1ABC"));
    CPPUNIT_ASSERT(!store.find("K1ABC"));
    CPPUNIT_ASSERT(!fs::exists(scratch.path() / "keys"));

    const std::shared_ptr<const dqvn::crypto::KeyPair> first =
        store.key_for_callsign("K1ABC");
    CPPUNIT_ASSERT(store.has("K1ABC"));
    CPPUNIT_ASSERT(fs::exists(store.key_path("K1ABC")));
    // A generated callsign key is an identity key, which is what a submission
    // may be signed with (crypto::kIdentityAlgorithm).
    CPPUNIT_ASSERT_EQUAL(std::string(dqvn::crypto::kIdentityAlgorithm), first->algorithm());

    // The second and third uses must be the same key, not a fresh one: the key
    // a station publishes for a callsign is the key it signs with from then on.
    const std::shared_ptr<const dqvn::crypto::KeyPair> second =
        store.key_for_callsign("K1ABC");
    const std::shared_ptr<const dqvn::crypto::KeyPair> found = store.find("K1ABC");
    CPPUNIT_ASSERT(found);
    assert_same_key(*first, *second);
    assert_same_key(*first, *found);

    // A second store on the same directory finds the same key, which is what
    // makes the key outlive the process that generated it.
    const dqvn::CallsignKeyStore reopened((scratch.path() / "keys").string());
    assert_same_key(*first, *reopened.key_for_callsign("K1ABC"));

    // A different callsign gets a different key.
    CPPUNIT_ASSERT(!store.has("W2DEF"));
    const std::shared_ptr<const dqvn::crypto::KeyPair> other =
        store.key_for_callsign("W2DEF");
    CPPUNIT_ASSERT(other->public_key() != first->public_key());
    CPPUNIT_ASSERT(fs::exists(store.key_path("W2DEF")));
}

void
CallsignKeyStoreSuite::testOneKeyForEverySpellingOfACallsign()
{
    dqvn_test::TempDir scratch("dqvn-keys-");
    const dqvn::CallsignKeyStore store((scratch.path() / "keys").string());

    // The network sees the normalized callsign, so its key must be the one held
    // for that form whatever the operator typed.  Two keys for one callsign
    // would sign submissions the other side cannot check against the key it
    // learned first.
    const std::shared_ptr<const dqvn::crypto::KeyPair> first =
        store.key_for_callsign("w1aw/3");
    assert_same_key(*first, *store.key_for_callsign("W1AW/3"));
    assert_same_key(*first, *store.key_for_callsign(" W1AW/3 "));

    // One file, under the transformed name, and no second one beside it.
    CPPUNIT_ASSERT(fs::exists(scratch.path() / "keys" / "W1AW_3.pem"));
    std::size_t files = 0;
    for (const fs::directory_entry& entry :
         fs::directory_iterator(scratch.path() / "keys")) {
        CPPUNIT_ASSERT(entry.is_regular_file());
        ++files;
    }
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), files);
}

void
CallsignKeyStoreSuite::testFindOnAnEmptyStoreDoesNotCreateIt()
{
    dqvn_test::TempDir scratch("dqvn-keys-");
    const dqvn::CallsignKeyStore store((scratch.path() / "keys").string());

    // A store that is only asked questions leaves nothing behind: reading is
    // not a reason to create a directory, and a callsign that cannot be named
    // is a "no", not an error, for the question "is there one".
    CPPUNIT_ASSERT(!store.has("K1ABC"));
    CPPUNIT_ASSERT(!store.has("@!"));
    CPPUNIT_ASSERT(!store.find("K1ABC"));
    CPPUNIT_ASSERT(!fs::exists(scratch.path() / "keys"));
}

void
CallsignKeyStoreSuite::testStoredKeyIsTheOneGenerated()
{
    dqvn_test::TempDir scratch("dqvn-keys-");
    const dqvn::CallsignKeyStore store((scratch.path() / "keys").string());
    const std::shared_ptr<const dqvn::crypto::KeyPair> generated =
        store.key_for_callsign("K1ABC");

    // The file holds a PKCS#8 private key PEM (not the POC's raw 32 bytes), and
    // what it holds is the key that was returned: a signature made with the
    // loaded key verifies under the generated key's public key.  The load is
    // the algorithm-agnostic one, as the store's own load is.
    const std::string path = store.key_path("K1ABC");
    const std::string text = read_text(path);
    CPPUNIT_ASSERT(text.find("-----BEGIN PRIVATE KEY-----") != std::string::npos);
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), generated->algorithm());
    CPPUNIT_ASSERT_EQUAL(384u, generated->bits());
    CPPUNIT_ASSERT(generated->private_key().size() > 32);

    const std::unique_ptr<dqvn::crypto::KeyPair> loaded =
        dqvn::crypto::KeyPair::load_private_key_pem(text);
    const std::vector<uint8_t> message{1, 2, 3, 4};
    CPPUNIT_ASSERT(generated->verify(loaded->sign(message), message));
    CPPUNIT_ASSERT_EQUAL(generated->fingerprint_wire(), loaded->fingerprint_wire());
}

void
CallsignKeyStoreSuite::testKeyFileIsPrivateWithPrivateDirectory()
{
    if (!dqvn_test::has_posix_file_modes()) {
        dqvn_test::skip("no POSIX file modes on this platform");
        return;
    }

    dqvn_test::TempDir scratch("dqvn-keys-");
    const dqvn::CallsignKeyStore store((scratch.path() / "a" / "b").string());
    (void)store.key_for_callsign("K1ABC");

    // The key itself is 0600 and the directory that holds it is 0700, so
    // another user can neither read the key nor list the callsigns it is held
    // for.  The intermediate directory the store had to create keeps the
    // ordinary 0755 create_directories() gives it: it is on the way to the
    // store, not the store.
    CPPUNIT_ASSERT_EQUAL(0600UL, dqvn_test::file_mode_bits(store.key_path("K1ABC")));
    CPPUNIT_ASSERT_EQUAL(0700UL, dqvn_test::file_mode_bits(scratch.path() / "a" / "b"));
    CPPUNIT_ASSERT_EQUAL(0755UL, dqvn_test::file_mode_bits(scratch.path() / "a"));
    CPPUNIT_ASSERT(dqvn::Platform::instance().file_is_private(store.key_path("K1ABC")));
}

void
CallsignKeyStoreSuite::testPrivateDirectoryTightensAnExistingOpenOne()
{
    if (!dqvn_test::has_posix_file_modes()) {
        dqvn_test::skip("no POSIX file modes on this platform");
        return;
    }

    dqvn_test::TempDir scratch("dqvn-keys-");
    const fs::path dir = scratch.path() / "keys";
    CPPUNIT_ASSERT(fs::create_directory(dir));
    CPPUNIT_ASSERT(dqvn_test::set_file_mode(dir, 0755));

    // A directory left open by an earlier release or by the operator is
    // brought to 0700 when a key is written into it, rather than trusted
    // because it already exists.
    const dqvn::CallsignKeyStore store(dir.string());
    (void)store.key_for_callsign("K1ABC");
    CPPUNIT_ASSERT_EQUAL(0700UL, dqvn_test::file_mode_bits(dir));
}

void
CallsignKeyStoreSuite::testFileThatIsNotAPemThrows()
{
    dqvn_test::TempDir scratch("dqvn-keys-");
    const fs::path dir = scratch.path() / "keys";
    CPPUNIT_ASSERT(fs::create_directory(dir));
    const dqvn::CallsignKeyStore store(dir.string());
    write_text(store.key_path("K1ABC"), "this is not a key\n");

    // A file at the key's path that is not the key is reported, never replaced
    // with a fresh key: replacing it would silently abandon the key already
    // published for that callsign.
    CPPUNIT_ASSERT(store.has("K1ABC"));
    try {
        (void)store.find("K1ABC");
        CPPUNIT_FAIL("a key file that is not a PEM was accepted");
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT(std::string(e.what()).find("cannot load the callsign signing key")
                       != std::string::npos);
        CPPUNIT_ASSERT(std::string(e.what()).find(store.key_path("K1ABC"))
                       != std::string::npos);
    }
    CPPUNIT_ASSERT_THROW(store.key_for_callsign("K1ABC"), std::runtime_error);
    // The file the store refused is the file that is still there.
    CPPUNIT_ASSERT_EQUAL(std::string("this is not a key\n"),
                         read_text(store.key_path("K1ABC")));
}

void
CallsignKeyStoreSuite::testPublicKeyPemIsNotAccepted()
{
    dqvn_test::TempDir scratch("dqvn-keys-");
    const fs::path dir = scratch.path() / "keys";
    CPPUNIT_ASSERT(fs::create_directory(dir));
    const dqvn::CallsignKeyStore store(dir.string());

    // A public key cannot sign, and a submission signed with a key that is not
    // there is not what the operator asked for: the store holds private keys
    // only.
    const dqvn::crypto::P384KeyPair key = dqvn::crypto::P384KeyPair::generate();
    dqvn::Platform::instance().write_file_atomic(store.key_path("K1ABC"),
                                                 key.public_key_pem());
    CPPUNIT_ASSERT_THROW(store.find("K1ABC"), std::runtime_error);
    CPPUNIT_ASSERT_THROW(store.key_for_callsign("K1ABC"), std::runtime_error);
}

// A callsign signing key must be an identity key: the algorithm-agnostic
// private-key loader accepts RSA (that is what an LoTW certificate is), so
// without this rule the store would hand a caller an RSA key to sign a
// submission with, and no node could verify it.
void
CallsignKeyStoreSuite::testRsaPrivateKeyIsNotACallsignKey()
{
    dqvn_test::TempDir scratch("dqvn-keys-");
    const fs::path dir = scratch.path() / "keys";
    CPPUNIT_ASSERT(fs::create_directory(dir));
    const dqvn::CallsignKeyStore store(dir.string());

    const dqvn::crypto::RsaKeyPair rsa = dqvn::crypto::RsaKeyPair::generate(2048);
    CPPUNIT_ASSERT_EQUAL(std::string("rsa"), rsa.algorithm());
    dqvn::Platform::instance().write_file_atomic(store.key_path("K1ABC"),
                                                 rsa.private_key_pem());

    CPPUNIT_ASSERT(store.has("K1ABC"));
    try {
        (void)store.find("K1ABC");
        CPPUNIT_FAIL("an RSA key was accepted as a callsign signing key");
    } catch (const std::runtime_error& e) {
        const std::string what = e.what();
        CPPUNIT_ASSERT(what.find("cannot load the callsign signing key") != std::string::npos);
        // The reason names the rule and the algorithm that broke it.
        CPPUNIT_ASSERT(what.find("the key is rsa") != std::string::npos);
        CPPUNIT_ASSERT(what.find(std::string("must be ")
                                 + dqvn::crypto::kIdentityAlgorithm) != std::string::npos);
    }
    CPPUNIT_ASSERT_THROW(store.key_for_callsign("K1ABC"), std::runtime_error);
}

// find_public_pem_by_fingerprint() returns the public PEM of the matching
// stored P-384 key, and an unsupported X25519 key file is refused rather than
// loaded.
void
CallsignKeyStoreSuite::testFindPublicPemAndLegacyRefusal()
{
    dqvn_test::TempDir scratch("dqvn-keys-");
    const dqvn::CallsignKeyStore store((scratch.path() / "keys").string());

    const std::shared_ptr<const dqvn::crypto::KeyPair> first =
        store.key_for_callsign("K1ABC");
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), first->algorithm());
    const std::optional<std::string> public_pem =
        store.find_public_pem_by_fingerprint(first->fingerprint_wire());
    CPPUNIT_ASSERT(public_pem.has_value());
    CPPUNIT_ASSERT_EQUAL(
        first->fingerprint_wire(),
        dqvn::crypto::KeyPair::load_public_key_pem(*public_pem)->fingerprint_wire());
    CPPUNIT_ASSERT(!store.find_public_pem_by_fingerprint(
                        dqvn::Base64::encode_urlsafe(
                            std::vector<uint8_t>(32, 0x66)))
                        .has_value());

    // An unsupported X25519 private key written into the store is reported by
    // find() and skipped by the fingerprint scan, never silently loaded.
    dqvn::Platform::instance().write_file_atomic(
        store.key_path("K2X25519"), dqvn_test::unsupported_x25519_private_pem());
    try {
        (void)store.find("K2X25519");
        CPPUNIT_FAIL("an unsupported X25519 private key was accepted");
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT(std::string(e.what()).find("cannot load the callsign signing key")
                       != std::string::npos);
    }
    CPPUNIT_ASSERT(!store.find_public_pem_by_fingerprint(
                        dqvn::Base64::encode_urlsafe(
                            std::vector<uint8_t>(32, 0x67)))
                        .has_value());
    // The valid P-384 key still answers by its fingerprint.
    CPPUNIT_ASSERT(store.find_public_pem_by_fingerprint(first->fingerprint_wire())
                       .has_value());
}

void
CallsignKeyStoreSuite::testReadableKeyFileIsTightened()
{
    if (!dqvn_test::has_posix_file_modes()) {
        dqvn_test::skip("no POSIX file modes on this platform");
        return;
    }

    dqvn_test::TempDir scratch("dqvn-keys-");
    const dqvn::CallsignKeyStore store((scratch.path() / "keys").string());
    const std::shared_ptr<const dqvn::crypto::KeyPair> key =
        store.key_for_callsign("K1ABC");

    // A key file someone widened is tightened when it is next loaded -- the
    // store's answer to the same mistake Config repairs on a configuration
    // that holds a private key -- and the key itself is unchanged.
    CPPUNIT_ASSERT(dqvn_test::set_file_mode(store.key_path("K1ABC"), 0644));
    const std::shared_ptr<const dqvn::crypto::KeyPair> found = store.find("K1ABC");
    CPPUNIT_ASSERT(found);
    assert_same_key(*key, *found);
    CPPUNIT_ASSERT_EQUAL(0600UL, dqvn_test::file_mode_bits(store.key_path("K1ABC")));
}

void
CallsignKeyStoreSuite::testUnreadableKeyFileThrows()
{
    if (!dqvn_test::has_posix_file_modes()
        || dqvn::Platform::instance().is_root()) {
        dqvn_test::skip("this host does not enforce file permissions for this user");
        return;
    }

    dqvn_test::TempDir scratch("dqvn-keys-");
    const dqvn::CallsignKeyStore store((scratch.path() / "keys").string());
    (void)store.key_for_callsign("K1ABC");
    CPPUNIT_ASSERT(dqvn_test::set_file_mode(store.key_path("K1ABC"), 0000));

    // A key that is there but cannot be read is a failure to report, with the
    // path in it, and not a key to generate.
    try {
        (void)store.find("K1ABC");
        CPPUNIT_FAIL("an unreadable key file was accepted");
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT(std::string(e.what()).find(store.key_path("K1ABC"))
                       != std::string::npos);
    }
}
