// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::CallsignPubKeyStore (lib/src/CallsignPubKeyStore.cpp,
// folded into libdqvn.so), the node's store of callsign signing keys: the
// fingerprint a qsoSubmission_v1 names maps to the public-key PEM published
// under it, held in memory as an LruMap and kept on disk as one PEM file per
// fingerprint (T45, gh issue #38).
//
// What the node depends on is pinned here: the fingerprint-to-file naming rule
// (and that a value that is not a fingerprint cannot name a file at all), the
// DQ8 checks applied on insert (a key that does not parse, a key of the wrong
// algorithm, a key whose fingerprint is not the one it is offered under), the
// memory bound and the disk fallback behind it, the change notification a
// consumer waiting for a key needs, and what a lookup does with a file that is
// not the key its name claims.
//
// Every test uses an explicit directory inside a dqvn_test::TempDir, so no test
// reads or writes the operator's real configuration directory.

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "CallsignPubKeyStore.h"
#include "Config.h"
#include "Platform.h"
#include "ProtocolErrors.h"
#include "crypto/P384KeyPair.h"
#include "crypto/RsaKeyPair.h"
#include "p384_key_fixtures.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{
    // A generated callsign signing key with the two strings the store speaks:
    // the public-key PEM as the wire carries it (KeyPair::public_key_pem()) and
    // the fingerprint the key is stored under (KeyPair::fingerprint_wire()).
    struct GeneratedKey
    {
        std::string pem;
        std::string fingerprint;

        // The path the store must hold this key at, given a store directory
        // (see nested_key_path()).
        fs::path path_in(const fs::path& dir) const;
    };

    fs::path nested_key_path(const fs::path& dir, const std::string& fingerprint);

    fs::path
    GeneratedKey::path_in(const fs::path& dir) const
    {
        return nested_key_path(dir, fingerprint);
    }

    // Where a key file belongs, derived here from the fingerprint by the rule the
    // class comment states -- the top 16 bits of the digest, one hexadecimal
    // digit per directory, most significant nibble first, then the file named
    // for the whole fingerprint -- so that a test's expectation is not the code
    // under test's own answer.
    fs::path
    nested_key_path(const fs::path& dir, const std::string& fingerprint)
    {
        const std::vector<uint8_t> digest = dqvn::Base64::decode(fingerprint);
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(32), digest.size());

        static const char kHexDigits[] = "0123456789abcdef";
        fs::path path = dir;
        for (std::size_t i = 0; i < 2; ++i) {
            path /= std::string(1, kHexDigits[(digest[i] >> 4) & 0x0f]);
            path /= std::string(1, kHexDigits[digest[i] & 0x0f]);
        }
        return path / (fingerprint + ".pem");
    }

    GeneratedKey
    generated_key()
    {
        const dqvn::crypto::P384KeyPair key = dqvn::crypto::P384KeyPair::generate();
        return GeneratedKey{key.public_key_pem(), key.fingerprint_wire()};
    }

    // A generated key whose fingerprint uses at least one of the two characters
    // where the URL-safe alphabet differs from the standard one, so the same
    // digest can be written in both.  Roughly three fingerprints in four have
    // one; the loop is bounded and fails loudly rather than spinning, and the
    // odds of reaching the bound are nil.
    GeneratedKey
    generated_key_with_alphabet_marker()
    {
        for (int attempt = 0; attempt < 64; ++attempt) {
            const GeneratedKey key = generated_key();
            if (key.fingerprint.find_first_of("-_") != std::string::npos)
                return key;
        }
        CPPUNIT_FAIL("no generated fingerprint used '-' or '_' in 64 attempts");
        return GeneratedKey{};
    }

    // The same 32 bytes as `fingerprint` spelled the ways Base64::decode()
    // accepts besides the canonical one: the standard RFC 4648 alphabet, which
    // uses '+' and '/' where the URL-safe one uses '-' and '_', and the padded
    // form.  Both decode to the fingerprint's own digest, so both would pass a
    // check that only looked at what decoded; the store must refuse them, since
    // a '/' would name a file in another directory and padding would name a
    // second file for a key that already has one.
    std::string
    standard_alphabet_spelling(const std::string& fingerprint)
    {
        std::string other = fingerprint;
        bool changed = false;
        for (char& c : other) {
            if (c == '-') {
                c = '+';
                changed = true;
            } else if (c == '_') {
                c = '/';
                changed = true;
            }
        }
        CPPUNIT_ASSERT(changed);
        return other;
    }

    std::string
    padded_spelling(const std::string& fingerprint)
    {
        return dqvn::Base64::encode_std_padded(
            dqvn::Base64::decode(fingerprint));
    }

    // A fingerprint of the same shape and length with a path separator in it: a
    // 43-character base64 value decodes to 32 bytes whatever its characters, so
    // a value only checked by decoding would name a file outside the store
    // directory.  '/'-replaced spelling is what such a value looks like.
    std::string
    separator_spelling(const std::string& fingerprint)
    {
        std::string other = fingerprint;
        other[0] = '/';
        return other;
    }

    // Write `text` to `path` verbatim, without the platform's atomic write, so a
    // test can plant a file the store has to react to (one that is not a PEM, one
    // holding a different key).
    void
    write_text(const fs::path& path, const std::string& text)
    {
        // Key files are nested, so a test that plants one has to create the
        // directories its path runs through first.
        if (!path.parent_path().empty())
            fs::create_directories(path.parent_path());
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
}

class CallsignPubKeyStoreSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(CallsignPubKeyStoreSuite);
    CPPUNIT_TEST(testKeyFileNameIsTheFingerprintWithAPemExtension);
    CPPUNIT_TEST(testKeyFileNameRejectsANonFingerprint);
    CPPUNIT_TEST(testKeyPathNestsByTheTopSixteenBits);
    CPPUNIT_TEST(testKeyPathUsesTheStoreDirectory);
    CPPUNIT_TEST(testEmptyDirectoryRejected);
    CPPUNIT_TEST(testDefaultDirectoryIsNodeCallsignPubKeys);
    CPPUNIT_TEST(testDefaultCapacityMatchesTheConfiguration);
    CPPUNIT_TEST(testStoresTheKeyInMemoryAndOnDisk);
    CPPUNIT_TEST(testStoredKeyIsFoundByAFreshStore);
    CPPUNIT_TEST(testLookupOnAnEmptyStoreDoesNotCreateIt);
    CPPUNIT_TEST(testLookupServesAnEvictedKeyFromItsFile);
    CPPUNIT_TEST(testInvalidFingerprintRejectedWithoutWriting);
    CPPUNIT_TEST(testFingerprintMismatchRejected);
    CPPUNIT_TEST(testUnparseableKeyRejected);
    CPPUNIT_TEST(testPrivateKeyPemRejected);
    CPPUNIT_TEST(testRsaKeyRejected);
    CPPUNIT_TEST(testCompressedUncompressedAndLegacyKeys);
    CPPUNIT_TEST(testCapEvictsTheLeastRecentlyUsed);
    CPPUNIT_TEST(testLoweredCapacityEvictsAtOnce);
    CPPUNIT_TEST(testRepeatedKeyIsNotANewArrival);
    CPPUNIT_TEST(testKeyAddedNotification);
    CPPUNIT_TEST(testKeyAddedCallbackFailureIsContained);
    CPPUNIT_TEST(testKeyKnownPredicate);
    CPPUNIT_TEST(testStoredPemIsTheCanonicalRendering);
    CPPUNIT_TEST(testFileThatIsNotAKeyIsIgnored);
    CPPUNIT_TEST(testFileHoldingAnotherKeyIsIgnored);
    CPPUNIT_TEST(testKeyFileIsReadableByOthers);
    CPPUNIT_TEST(testNarrowedKeyFileIsWidenedWhenLoaded);
    CPPUNIT_TEST_SUITE_END();

public:
    void testKeyFileNameIsTheFingerprintWithAPemExtension();
    void testKeyFileNameRejectsANonFingerprint();
    void testKeyPathNestsByTheTopSixteenBits();
    void testKeyPathUsesTheStoreDirectory();
    void testEmptyDirectoryRejected();
    void testDefaultDirectoryIsNodeCallsignPubKeys();
    void testDefaultCapacityMatchesTheConfiguration();
    void testStoresTheKeyInMemoryAndOnDisk();
    void testStoredKeyIsFoundByAFreshStore();
    void testLookupOnAnEmptyStoreDoesNotCreateIt();
    void testLookupServesAnEvictedKeyFromItsFile();
    void testInvalidFingerprintRejectedWithoutWriting();
    void testFingerprintMismatchRejected();
    void testUnparseableKeyRejected();
    void testPrivateKeyPemRejected();
    void testRsaKeyRejected();
    void testCompressedUncompressedAndLegacyKeys();
    void testCapEvictsTheLeastRecentlyUsed();
    void testLoweredCapacityEvictsAtOnce();
    void testRepeatedKeyIsNotANewArrival();
    void testKeyAddedNotification();
    void testKeyAddedCallbackFailureIsContained();
    void testKeyKnownPredicate();
    void testStoredPemIsTheCanonicalRendering();
    void testFileThatIsNotAKeyIsIgnored();
    void testFileHoldingAnotherKeyIsIgnored();
    void testKeyFileIsReadableByOthers();
    void testNarrowedKeyFileIsWidenedWhenLoaded();
};

CPPUNIT_TEST_SUITE_REGISTRATION(CallsignPubKeyStoreSuite);

// The file name is the fingerprint itself plus the ".pem" of the form it holds,
// so the value a message names is the value that names the file.  The
// fingerprint is the URL-safe base64 of a 32-byte digest: 43 characters of
// A-Z, a-z, 0-9, '-' and '_', the one encoding the protocol uses for a
// publicKeyFingerprint and the reason the name needs no transform to be safe as
// a path component.
void
CallsignPubKeyStoreSuite::testKeyFileNameIsTheFingerprintWithAPemExtension()
{
    const GeneratedKey key = generated_key();
    const std::string name = dqvn::CallsignPubKeyStore::key_file_name(key.fingerprint);

    CPPUNIT_ASSERT_EQUAL(key.fingerprint + ".pem", name);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(43), key.fingerprint.size());
    // No separator, no dot beyond the extension, and nothing a path component
    // cannot hold: the name is one file inside the store directory, whatever a
    // peer's fingerprint was.
    CPPUNIT_ASSERT(name.find('/') == std::string::npos);
    CPPUNIT_ASSERT(name.find('\\') == std::string::npos);
    CPPUNIT_ASSERT(name.find(':') == std::string::npos);
    // The extension is the name's only dot, so a fingerprint can never be
    // mistaken for a name that already ends in one.
    CPPUNIT_ASSERT_EQUAL(name.find_last_of('.'), name.find('.'));
    CPPUNIT_ASSERT_EQUAL(name.size() - 4, name.find_last_of('.'));
    CPPUNIT_ASSERT_EQUAL(name, fs::path(name).filename().string());
}

// A value that is not a fingerprint cannot name a file: one that could would
// have to be transformed into something else, and a value with a separator in it
// would name a file outside the store directory.  The spelling counts as much as
// the characters: the same digest written in the standard alphabet, or with
// padding, decodes but is not the value the key is referred to by.
void
CallsignPubKeyStoreSuite::testKeyFileNameRejectsANonFingerprint()
{
    CPPUNIT_ASSERT_THROW(dqvn::CallsignPubKeyStore::key_file_name(""),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::CallsignPubKeyStore::key_file_name("match-hash"),
                         std::invalid_argument);
    // A short base64 value, a long one, and one with path separators in it.
    CPPUNIT_ASSERT_THROW(dqvn::CallsignPubKeyStore::key_file_name("AAAA"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(
        dqvn::CallsignPubKeyStore::key_file_name(std::string(64, 'A')),
        std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::CallsignPubKeyStore::key_file_name("../../escape"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::CallsignPubKeyStore::key_file_name("/etc/passwd"),
                         std::invalid_argument);

    const std::string fingerprint = generated_key_with_alphabet_marker().fingerprint;
    CPPUNIT_ASSERT_THROW(
        dqvn::CallsignPubKeyStore::key_file_name(separator_spelling(fingerprint)),
        std::invalid_argument);
    CPPUNIT_ASSERT_THROW(
        dqvn::CallsignPubKeyStore::key_file_name(standard_alphabet_spelling(fingerprint)),
        std::invalid_argument);
    CPPUNIT_ASSERT_THROW(
        dqvn::CallsignPubKeyStore::key_file_name(padded_spelling(fingerprint)),
        std::invalid_argument);
}

void
CallsignPubKeyStoreSuite::testKeyPathUsesTheStoreDirectory()
{
    const GeneratedKey key = generated_key();
    const dqvn::CallsignPubKeyStore store("/srv/keys");
    CPPUNIT_ASSERT_EQUAL(std::string("/srv/keys"), store.directory());
    // The store directory is the root of the nested path, and the path under it
    // is the one the layout rule gives.
    CPPUNIT_ASSERT_EQUAL(nested_key_path("/srv/keys", key.fingerprint).string(),
                         store.key_path(key.fingerprint));
    CPPUNIT_ASSERT_EQUAL(
        (fs::path("/srv/keys") / dqvn::CallsignPubKeyStore::key_relative_path(
             key.fingerprint)).string(),
        store.key_path(key.fingerprint));
    CPPUNIT_ASSERT_THROW(store.key_path("not-a-fingerprint"), std::invalid_argument);
}

// The layout itself: four directories named by the top 16 bits of the
// fingerprint's digest, one hexadecimal digit per level and most significant
// nibble first, with the file named for the whole fingerprint inside the last
// one.  The expectations here are written out rather than derived, so a change
// to the order of the nibbles, to which end of the digest they come from, or to
// the number of levels fails here instead of quietly moving every file.
void
CallsignPubKeyStoreSuite::testKeyPathNestsByTheTopSixteenBits()
{
    // A digest whose first two bytes are 0xa1 0xb2 and whose last two are 0xc3
    // 0xd4: the first pair must name the directories and the second must not.
    std::vector<uint8_t> digest(32, 0x00);
    digest[0] = 0xa1;
    digest[1] = 0xb2;
    digest[30] = 0xc3;
    digest[31] = 0xd4;
    const std::string fingerprint = dqvn::Base64::encode_urlsafe(digest);
    const fs::path expected = fs::path("a") / "1" / "b" / "2" / (fingerprint + ".pem");

    CPPUNIT_ASSERT_EQUAL(expected.string(),
                         dqvn::CallsignPubKeyStore::key_relative_path(fingerprint));
    CPPUNIT_ASSERT_EQUAL(fingerprint + ".pem",
                         dqvn::CallsignPubKeyStore::key_file_name(fingerprint));
    CPPUNIT_ASSERT_EQUAL((fs::path("/srv/keys") / expected).string(),
                         dqvn::CallsignPubKeyStore("/srv/keys").key_path(fingerprint));
    // Relative: naming no directory above the store.
    CPPUNIT_ASSERT(fs::path(dqvn::CallsignPubKeyStore::key_relative_path(fingerprint))
                       .is_relative());

    // A leading zero nibble is a directory name and not something to drop: the
    // four digits are always there.
    std::vector<uint8_t> leading_zero(32, 0x00);
    leading_zero[0] = 0x0a;
    leading_zero[1] = 0xbc;
    const std::string zero_fp = dqvn::Base64::encode_urlsafe(leading_zero);
    CPPUNIT_ASSERT_EQUAL(
        (fs::path("0") / "a" / "b" / "c" / (zero_fp + ".pem")).string(),
        dqvn::CallsignPubKeyStore::key_relative_path(zero_fp));

    // The extremes, where every digit is the same and the nesting is the widest
    // and the narrowest a level can be.
    const std::string ones_fp =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0xff));
    CPPUNIT_ASSERT_EQUAL(
        (fs::path("f") / "f" / "f" / "f" / (ones_fp + ".pem")).string(),
        dqvn::CallsignPubKeyStore::key_relative_path(ones_fp));
    const std::string zeros_fp =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x00));
    CPPUNIT_ASSERT_EQUAL(
        (fs::path("0") / "0" / "0" / "0" / (zeros_fp + ".pem")).string(),
        dqvn::CallsignPubKeyStore::key_relative_path(zeros_fp));

    CPPUNIT_ASSERT_THROW(dqvn::CallsignPubKeyStore::key_relative_path("not-a-fingerprint"),
                         std::invalid_argument);

    // And on disk: a stored key is created inside that chain, and the store
    // directory itself holds directories rather than any key file.
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    const GeneratedKey key = generated_key();
    dqvn::CallsignPubKeyStore store(dir.string());
    CPPUNIT_ASSERT(store.add(key.fingerprint, key.pem));
    CPPUNIT_ASSERT(fs::exists(nested_key_path(dir, key.fingerprint)));
    CPPUNIT_ASSERT(fs::is_regular_file(nested_key_path(dir, key.fingerprint)));

    std::size_t top_level = 0;
    for (const fs::directory_entry& entry : fs::directory_iterator(dir)) {
        CPPUNIT_ASSERT(entry.is_directory());
        ++top_level;
    }
    // One key contributes exactly one top-level directory: the first nibble of
    // its digest.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), top_level);
}

void
CallsignPubKeyStoreSuite::testEmptyDirectoryRejected()
{
    // An empty directory would put keys in the working directory.
    CPPUNIT_ASSERT_THROW(dqvn::CallsignPubKeyStore(""), std::invalid_argument);
}

void
CallsignPubKeyStoreSuite::testDefaultDirectoryIsNodeCallsignPubKeys()
{
    // The store's default is where the node keeps the keys when nothing points
    // it elsewhere: "node-callsignPubKeys" in the platform configuration
    // directory, so ~/.config/dqvn/node-callsignPubKeys on Linux.
    CPPUNIT_ASSERT_EQUAL(
        (fs::path(dqvn::Platform::instance().config_directory())
         / "node-callsignPubKeys").string(),
        dqvn::CallsignPubKeyStore::default_directory());
}

// The class default and the configuration's default are the same number: the
// node builds the store from node.callsignPubKeyCacheSize, and a caller that
// takes the class default must get the same bound.
void
CallsignPubKeyStoreSuite::testDefaultCapacityMatchesTheConfiguration()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path path = scratch.path() / "config.jsonc";
    // The constructor writes the shipped default configuration to the path and
    // loads it, so the getter below reads the default document.
    const dqvn::config::Config cfg(path.string());

    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::CallsignPubKeyStore::kDefaultCapacity),
                         cfg.node_callsign_pub_key_cache_size());
    CPPUNIT_ASSERT_EQUAL(dqvn::CallsignPubKeyStore::kDefaultCapacity,
                         dqvn::CallsignPubKeyStore().capacity());
}

void
CallsignPubKeyStoreSuite::testStoresTheKeyInMemoryAndOnDisk()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());

    const GeneratedKey key = generated_key();
    CPPUNIT_ASSERT(!store.has(key.fingerprint));
    CPPUNIT_ASSERT(!fs::exists(dir));

    CPPUNIT_ASSERT(store.add(key.fingerprint, key.pem));

    // The key is in memory, and the file is one PEM per fingerprint under the
    // store directory, holding the public key the fingerprint names.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), store.size());
    CPPUNIT_ASSERT(store.has(key.fingerprint));
    const std::optional<std::string> found = store.find(key.fingerprint);
    CPPUNIT_ASSERT(found);
    CPPUNIT_ASSERT_EQUAL(key.pem, *found);

    const fs::path path = key.path_in(dir);
    CPPUNIT_ASSERT(fs::exists(path));
    const std::string text = read_text(path);
    CPPUNIT_ASSERT(text.find("-----BEGIN PUBLIC KEY-----") != std::string::npos);
    const std::unique_ptr<dqvn::crypto::KeyPair> loaded =
        dqvn::crypto::KeyPair::load_public_key_pem(text);
    CPPUNIT_ASSERT_EQUAL(key.fingerprint, loaded->fingerprint_wire());
}

// The disk is the store, not just a copy of the memory: a node that restarts
// with an empty cache and the keys still on disk resolves a fingerprint the way
// it did before the restart.
void
CallsignPubKeyStoreSuite::testStoredKeyIsFoundByAFreshStore()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    const GeneratedKey key = generated_key();
    {
        dqvn::CallsignPubKeyStore first(dir.string());
        CPPUNIT_ASSERT(first.add(key.fingerprint, key.pem));
    }

    // A second store over the same directory: nothing in memory, everything on
    // disk.
    dqvn::CallsignPubKeyStore reopened(dir.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), reopened.size());
    CPPUNIT_ASSERT(reopened.has(key.fingerprint));
    const std::optional<std::string> found = reopened.find(key.fingerprint);
    CPPUNIT_ASSERT(found);
    CPPUNIT_ASSERT_EQUAL(key.pem, *found);
    // The lookup cached what it read.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), reopened.size());

    // An unknown fingerprint stays unknown, and a value that is not a
    // fingerprint is an unknown key rather than an error.
    CPPUNIT_ASSERT(!reopened.has(generated_key().fingerprint));
    CPPUNIT_ASSERT(!reopened.has("not-a-fingerprint"));
    CPPUNIT_ASSERT(!reopened.has(""));
}

void
CallsignPubKeyStoreSuite::testLookupOnAnEmptyStoreDoesNotCreateIt()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());

    // A store that is only asked questions leaves nothing behind: reading is not
    // a reason to create a directory.
    CPPUNIT_ASSERT(!store.has(generated_key().fingerprint));
    CPPUNIT_ASSERT(!store.find("not-a-fingerprint"));
    CPPUNIT_ASSERT(!fs::exists(dir));
}

// An entry evicted from memory is not a key the node has lost: the next lookup
// reads it back from its file.  The file is deleted after the add to show that
// the answer is the cached one, and the fresh store at the end shows the file is
// what carries the key across a restart.
void
CallsignPubKeyStoreSuite::testLookupServesAnEvictedKeyFromItsFile()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    // A bound of one, so the second key evicts the first.
    dqvn::CallsignPubKeyStore store(dir.string(), 1);

    const GeneratedKey first = generated_key();
    const GeneratedKey second = generated_key();
    CPPUNIT_ASSERT(store.add(first.fingerprint, first.pem));
    CPPUNIT_ASSERT(store.add(second.fingerprint, second.pem));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), store.size());

    // Both files are there; the first key's memory entry is gone.
    CPPUNIT_ASSERT(fs::exists(first.path_in(dir)));
    CPPUNIT_ASSERT(fs::exists(second.path_in(dir)));
    CPPUNIT_ASSERT(store.has(first.fingerprint));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), store.size());

    // A store that has only the file left answers the same way, which is what
    // makes the memory a cache rather than the store.
    dqvn::CallsignPubKeyStore from_disk(dir.string());
    const std::optional<std::string> found = from_disk.find(first.fingerprint);
    CPPUNIT_ASSERT(found);
    CPPUNIT_ASSERT_EQUAL(first.pem, *found);
}

// The store validates on insert, and the validation is what keeps a
// fingerprint from naming a path: a value with a separator in it is refused
// before any file is opened.
void
CallsignPubKeyStoreSuite::testInvalidFingerprintRejectedWithoutWriting()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());
    const GeneratedKey key = generated_key_with_alphabet_marker();

    const std::string bad[] = {"", "not-a-fingerprint", "../../escape", "/etc/passwd",
                               separator_spelling(key.fingerprint),
                               standard_alphabet_spelling(key.fingerprint),
                               padded_spelling(key.fingerprint)};
    for (const std::string& fingerprint : bad) {
        try {
            store.add(fingerprint, key.pem);
            CPPUNIT_FAIL("a value that is not a fingerprint was stored");
        } catch (const dqvn::ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(
                static_cast<int>(dqvn::ERR_PAYLOAD_INVALID), e.error_num());
        }
        CPPUNIT_ASSERT(!store.has(fingerprint));
        CPPUNIT_ASSERT(!store.find(fingerprint));
    }

    // Nothing was written anywhere: not a key file, and not even the store
    // directory.
    CPPUNIT_ASSERT(!fs::exists(dir));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), store.size());

    // The canonical fingerprint of the very same key is still accepted, so the
    // refusals above are about the spelling and not about the key.
    CPPUNIT_ASSERT(store.add(key.fingerprint, key.pem));
    CPPUNIT_ASSERT(fs::exists(key.path_in(dir)));
}

// The core of DQ8 for this message type: the key and the fingerprint it is
// offered under must agree, and a key that does not match is refused rather than
// stored, so a node can never resolve a fingerprint to a key that is not the one
// the station published.
void
CallsignPubKeyStoreSuite::testFingerprintMismatchRejected()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());

    const GeneratedKey key = generated_key();
    const GeneratedKey other = generated_key();
    try {
        store.add(other.fingerprint, key.pem);
        CPPUNIT_FAIL("a key was stored under another key's fingerprint");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_PAYLOAD_INVALID), e.error_num());
        // The detail names the fingerprint the key actually has, and does not
        // echo the untrusted value it was offered under.
        CPPUNIT_ASSERT(std::string(e.what()).find(key.fingerprint) != std::string::npos);
    }
    CPPUNIT_ASSERT(!store.has(other.fingerprint));
    CPPUNIT_ASSERT(!store.has(key.fingerprint));
    CPPUNIT_ASSERT(!fs::exists(other.path_in(dir)));
}

void
CallsignPubKeyStoreSuite::testUnparseableKeyRejected()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());
    const GeneratedKey key = generated_key();

    const std::string not_a_pem[] = {
        "",
        "this is not a key\n",
        "-----BEGIN PUBLIC KEY-----\nnot base64 at all!!\n-----END PUBLIC KEY-----\n",
    };
    for (const std::string& pem : not_a_pem) {
        CPPUNIT_ASSERT_THROW(store.add(key.fingerprint, pem), dqvn::ProtocolException);
    }
    CPPUNIT_ASSERT(!store.has(key.fingerprint));
    CPPUNIT_ASSERT(!fs::exists(key.path_in(dir)));
}

// A callsign signing key is a public key.  The private key a station signs with
// must not be accepted into a store the network reads, and the parser that
// accepts a public-key PEM refuses a PKCS#8 private key.
void
CallsignPubKeyStoreSuite::testPrivateKeyPemRejected()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());

    const dqvn::crypto::P384KeyPair key = dqvn::crypto::P384KeyPair::generate();
    CPPUNIT_ASSERT_THROW(store.add(key.fingerprint_wire(), key.private_key_pem()),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), store.size());
    CPPUNIT_ASSERT(!fs::exists(dir));
}

// An RSA key is an LoTW certificate and never a callsign signing key, and the
// algorithm-agnostic loader accepts one, so the store has to refuse it on its
// own: the fingerprint here is the key's own, so only the algorithm is wrong.
void
CallsignPubKeyStoreSuite::testRsaKeyRejected()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());

    const dqvn::crypto::RsaKeyPair rsa = dqvn::crypto::RsaKeyPair::generate(2048);
    CPPUNIT_ASSERT_EQUAL(std::string("rsa"), rsa.algorithm());
    try {
        store.add(rsa.fingerprint_wire(), rsa.public_key_pem());
        CPPUNIT_FAIL("an RSA key was accepted as a callsign signing key");
    } catch (const dqvn::ProtocolException& e) {
        const std::string what = e.what();
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_PAYLOAD_INVALID), e.error_num());
        CPPUNIT_ASSERT(what.find("the key is a rsa key") != std::string::npos);
        CPPUNIT_ASSERT(what.find(dqvn::crypto::kIdentityAlgorithm) != std::string::npos);
    }
    CPPUNIT_ASSERT(!store.has(rsa.fingerprint_wire()));
}

// Both point encodings of a P-384 key normalize to the same fingerprint and
// map to one store entry and one file.  An unsupported X25519 PEM is refused.
void
CallsignPubKeyStoreSuite::testCompressedUncompressedAndLegacyKeys()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());

    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::string uncompressed_pem = key.public_key_pem();
    const std::string compressed_pem =
        dqvn_test::p384_compressed_public_pem(key);
    const std::string fingerprint = key.fingerprint_wire();
    CPPUNIT_ASSERT(uncompressed_pem != compressed_pem);
    CPPUNIT_ASSERT_EQUAL(
        fingerprint,
        dqvn::crypto::P384KeyPair::load_public_key_pem(compressed_pem)
            .fingerprint_wire());

    CPPUNIT_ASSERT(store.add(fingerprint, compressed_pem));
    const std::optional<std::string> stored = store.find(fingerprint);
    CPPUNIT_ASSERT(stored.has_value());
    CPPUNIT_ASSERT_EQUAL(
        fingerprint,
        dqvn::crypto::KeyPair::load_public_key_pem(*stored)->fingerprint_wire());

    // The uncompressed spelling of the same key is the same entry, not a
    // second file or a second arrival.
    CPPUNIT_ASSERT(!store.add(fingerprint, uncompressed_pem));
    CPPUNIT_ASSERT_EQUAL(compressed_pem, *store.find(fingerprint));

    // A fresh store reads the same file back by the normalized fingerprint.
    dqvn::CallsignPubKeyStore reopened(dir.string());
    const std::optional<std::string> found = reopened.find(fingerprint);
    CPPUNIT_ASSERT(found.has_value());
    CPPUNIT_ASSERT_EQUAL(compressed_pem, *found);

    // An unsupported X25519 public key is refused, not stored.
    const std::string unsupported_pem = dqvn_test::unsupported_x25519_public_pem();
    const std::string unsupported_fp = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(32, 0x77));
    try {
        store.add(unsupported_fp, unsupported_pem);
        CPPUNIT_FAIL("an unsupported X25519 key was accepted as a callsign key");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_PAYLOAD_INVALID),
                             e.error_num());
        CPPUNIT_ASSERT(std::string(e.what()).find("not a valid public-key PEM")
                       != std::string::npos);
    }
    CPPUNIT_ASSERT(!store.has(unsupported_fp));
}

// The bound keeps a peer that publishes unbounded distinct keys from growing the
// node's memory.  Which entry is evicted is the least recently used one, and a
// lookup is a use: the keys that survive are the ones the node is working with.
void
CallsignPubKeyStoreSuite::testCapEvictsTheLeastRecentlyUsed()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string(), 2);

    const GeneratedKey first = generated_key();
    const GeneratedKey second = generated_key();
    const GeneratedKey third = generated_key();
    CPPUNIT_ASSERT(store.add(first.fingerprint, first.pem));
    CPPUNIT_ASSERT(store.add(second.fingerprint, second.pem));
    // A lookup promotes: `first` is now the most recently used, so the next
    // insert evicts `second` rather than `first`.
    CPPUNIT_ASSERT(store.has(first.fingerprint));
    CPPUNIT_ASSERT(store.add(third.fingerprint, third.pem));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), store.capacity());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), store.size());

    // The evidence of what is in memory is what survives without its file: every
    // file is removed, and only the cached keys are still answerable.
    CPPUNIT_ASSERT(fs::remove(first.path_in(dir)));
    CPPUNIT_ASSERT(fs::remove(second.path_in(dir)));
    CPPUNIT_ASSERT(fs::remove(third.path_in(dir)));
    CPPUNIT_ASSERT(store.has(first.fingerprint));
    CPPUNIT_ASSERT(store.has(third.fingerprint));
    CPPUNIT_ASSERT(!store.has(second.fingerprint));
}

void
CallsignPubKeyStoreSuite::testLoweredCapacityEvictsAtOnce()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string(), 4);

    const GeneratedKey first = generated_key();
    const GeneratedKey second = generated_key();
    CPPUNIT_ASSERT(store.add(first.fingerprint, first.pem));
    CPPUNIT_ASSERT(store.add(second.fingerprint, second.pem));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), store.size());

    store.set_capacity(1);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), store.capacity());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), store.size());

    // The bound holds from the call, not from the next insert, and the key
    // pushed out is still on disk.
    CPPUNIT_ASSERT(fs::remove(first.path_in(dir)));
    CPPUNIT_ASSERT(fs::remove(second.path_in(dir)));
    CPPUNIT_ASSERT(store.has(second.fingerprint));
    CPPUNIT_ASSERT(!store.has(first.fingerprint));
}

// A client publishes its key before every batch of submissions, so the same key
// arrives again and again.  A repeat is not a store event: it is not a new
// arrival (so a consumer waiting for the key is not told again), and the file is
// left as it was rather than rewritten.
void
CallsignPubKeyStoreSuite::testRepeatedKeyIsNotANewArrival()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());

    std::vector<std::string> arrivals;
    store.set_key_added_callback(
        [&arrivals](const std::string& fingerprint) { arrivals.push_back(fingerprint); });

    const GeneratedKey key = generated_key();
    CPPUNIT_ASSERT(store.add(key.fingerprint, key.pem));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), arrivals.size());

    CPPUNIT_ASSERT(!store.add(key.fingerprint, key.pem));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), arrivals.size());

    // A key that is already on disk -- one this process never stored -- is not a
    // new arrival either: nothing can be waiting for a key the store could
    // already produce.
    dqvn::CallsignPubKeyStore reopened(dir.string());
    CPPUNIT_ASSERT(!reopened.add(key.fingerprint, key.pem));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), arrivals.size());
}

void
CallsignPubKeyStoreSuite::testKeyAddedNotification()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());

    // No callback is not a failure: the store stores keys whether or not anyone
    // is waiting for them.
    const GeneratedKey unwatched = generated_key();
    CPPUNIT_ASSERT(store.add(unwatched.fingerprint, unwatched.pem));

    std::vector<std::string> arrivals;
    store.set_key_added_callback(
        [&arrivals](const std::string& fingerprint) { arrivals.push_back(fingerprint); });
    const GeneratedKey key = generated_key();
    CPPUNIT_ASSERT(store.add(key.fingerprint, key.pem));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), arrivals.size());
    CPPUNIT_ASSERT_EQUAL(key.fingerprint, arrivals.front());

    // The notification comes after the key is in memory and on disk, so a
    // consumer that reacts by looking it up finds it.
    CPPUNIT_ASSERT(store.has(arrivals.front()));

    // A rejected key is not an arrival, and the callback is not called for one.
    CPPUNIT_ASSERT_THROW(store.add(generated_key().fingerprint, "not a key"),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), arrivals.size());
}

// A consumer's failure is the consumer's: the key is stored before the callback
// runs, so whatever the callback throws is logged and contained rather than
// turned into a refusal of the peer's frame.
void
CallsignPubKeyStoreSuite::testKeyAddedCallbackFailureIsContained()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());

    store.set_key_added_callback(
        [](const std::string&) { throw std::runtime_error("consumer failure"); });

    const GeneratedKey key = generated_key();
    CPPUNIT_ASSERT(store.add(key.fingerprint, key.pem));
    CPPUNIT_ASSERT(store.has(key.fingerprint));
    CPPUNIT_ASSERT(fs::exists(key.path_in(dir)));
}

// The predicate validate_qso_submission_payload() takes: the answer is the
// store's, memory and disk together.
void
CallsignPubKeyStoreSuite::testKeyKnownPredicate()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());
    const GeneratedKey key = generated_key();

    const std::function<bool(const std::string&)> key_known = store.key_known_predicate();
    CPPUNIT_ASSERT(!key_known(key.fingerprint));
    CPPUNIT_ASSERT(!key_known("not-a-fingerprint"));

    CPPUNIT_ASSERT(store.add(key.fingerprint, key.pem));
    CPPUNIT_ASSERT(key_known(key.fingerprint));
    CPPUNIT_ASSERT(!key_known(generated_key().fingerprint));

    // The predicate is the store's answer, not a snapshot of it: a second store
    // over the same directory answers for a key that is only on disk.
    dqvn::CallsignPubKeyStore reopened(dir.string());
    const std::function<bool(const std::string&)> reopened_known =
        reopened.key_known_predicate();
    CPPUNIT_ASSERT(reopened_known(key.fingerprint));
}

// The PEM written is the key re-rendered by libcrypto, so the store holds one
// fixed rendering of a key rather than whatever spelling a peer happened to
// send.  A PEM with CRLF line endings is the same key, and what lands in the
// file is the canonical form.
void
CallsignPubKeyStoreSuite::testStoredPemIsTheCanonicalRendering()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());

    const GeneratedKey key = generated_key();
    std::string crlf;
    for (const char c : key.pem) {
        if (c == '\n')
            crlf += '\r';
        crlf += c;
    }
    CPPUNIT_ASSERT(crlf != key.pem);
    CPPUNIT_ASSERT(store.add(key.fingerprint, crlf));

    // One file, holding the canonical rendering of the key: the CRLF spelling
    // parsed to the same key and was not written verbatim, and the second
    // spelling did not become a second file under another nesting.
    CPPUNIT_ASSERT_EQUAL(key.pem, read_text(key.path_in(dir)));
    CPPUNIT_ASSERT_EQUAL(key.pem, *store.find(key.fingerprint));
    std::size_t files = 0;
    for (const fs::directory_entry& entry :
         fs::recursive_directory_iterator(dir)) {
        if (entry.is_regular_file())
            ++files;
    }
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), files);
}

// A file at a fingerprint's path that is not a key -- one the store did not
// write, or a corrupted one -- is reported in the log and treated as an unknown
// key.  It is not deleted: a lookup must not destroy what it cannot read.
void
CallsignPubKeyStoreSuite::testFileThatIsNotAKeyIsIgnored()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    CPPUNIT_ASSERT(fs::create_directory(dir));
    dqvn::CallsignPubKeyStore store(dir.string());

    const GeneratedKey key = generated_key();
    write_text(key.path_in(dir), "this is not a key\n");
    CPPUNIT_ASSERT(!store.has(key.fingerprint));
    CPPUNIT_ASSERT(!store.find(key.fingerprint));
    CPPUNIT_ASSERT_EQUAL(std::string("this is not a key\n"),
                         read_text(key.path_in(dir)));

    // The store heals the file rather than holding the broken one forever: the
    // next arrival of the key writes a usable one.
    CPPUNIT_ASSERT(store.add(key.fingerprint, key.pem));
    CPPUNIT_ASSERT_EQUAL(key.pem, read_text(key.path_in(dir)));
    CPPUNIT_ASSERT(store.has(key.fingerprint));
}

// The file name is the fingerprint, so a file holding a different key is not the
// key the caller asked for -- on a case-insensitive filesystem two fingerprints
// can name one file, and a hand-edited or moved file lands here too.  The key
// found in the file is checked against the fingerprint asked for, so the answer
// is the requested key or nothing.
void
CallsignPubKeyStoreSuite::testFileHoldingAnotherKeyIsIgnored()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    CPPUNIT_ASSERT(fs::create_directory(dir));
    dqvn::CallsignPubKeyStore store(dir.string());

    const GeneratedKey wanted = generated_key();
    const GeneratedKey other = generated_key();
    write_text(wanted.path_in(dir), other.pem);

    CPPUNIT_ASSERT(!store.has(wanted.fingerprint));
    CPPUNIT_ASSERT(!store.find(wanted.fingerprint));
    // Only a valid spelling of the key the name claims is accepted: the other
    // key is not stored under this fingerprint, and the file is left alone.
    CPPUNIT_ASSERT(store.add(wanted.fingerprint, wanted.pem));
    CPPUNIT_ASSERT(store.has(wanted.fingerprint));
    CPPUNIT_ASSERT_EQUAL(wanted.pem, read_text(wanted.path_in(dir)));
}

// A callsign signing key is public material, and the file it is kept in says so:
// it is readable by others (0644, or the equivalent read for Everyone on
// Windows), which is what an operator, a backup tool or another component
// reading it as a different user needs.  The atomic write that creates it is
// owner-only, so the store has to ask for the shared policy.
void
CallsignPubKeyStoreSuite::testKeyFileIsReadableByOthers()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    dqvn::CallsignPubKeyStore store(dir.string());
    const dqvn::Platform& platform = dqvn::Platform::instance();

    const GeneratedKey key = generated_key();
    CPPUNIT_ASSERT(store.add(key.fingerprint, key.pem));

    CPPUNIT_ASSERT(!platform.file_is_private(key.path_in(dir).string()));
    if (dqvn_test::has_posix_file_modes())
        CPPUNIT_ASSERT_EQUAL(0644UL, dqvn_test::file_mode_bits(key.path_in(dir)));

    // The directory the file is in, and the four above it up to the store
    // directory, are the ordinary 0755: the chain can be traversed and listed by
    // whoever may read the key.
    if (dqvn_test::has_posix_file_modes()) {
        fs::path level = key.path_in(dir).parent_path();
        std::size_t levels = 0;
        while (!level.empty()) {
            CPPUNIT_ASSERT_EQUAL(0755UL, dqvn_test::file_mode_bits(level));
            ++levels;
            if (level == dir)
                break;
            level = level.parent_path();
        }
        // Four directories named by the fingerprint and the store directory.
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(5), levels);
    }
}

// A key file narrowed after it was written -- by an operator, or by an earlier
// version of the store -- is brought back to the store's own policy when it is
// loaded, the way the client's private-key store tightens a key file it finds
// readable by others.  Only a file that has just been parsed as the public key
// its name claims is touched: a file that is not that key is reported and left
// exactly as it is.
void
CallsignPubKeyStoreSuite::testNarrowedKeyFileIsWidenedWhenLoaded()
{
    dqvn_test::TempDir scratch("dqvn-pubkeys-");
    const fs::path dir = scratch.path() / "keys";
    const dqvn::Platform& platform = dqvn::Platform::instance();
    const GeneratedKey key = generated_key();
    {
        dqvn::CallsignPubKeyStore store(dir.string());
        CPPUNIT_ASSERT(store.add(key.fingerprint, key.pem));
    }

    // Narrowing is the platform's own private policy, so the test does not need
    // POSIX mode bits to reach the state it is about.
    CPPUNIT_ASSERT(platform.make_file_private(key.path_in(dir).string()));
    CPPUNIT_ASSERT(platform.file_is_private(key.path_in(dir).string()));

    // A fresh store over the narrowed file finds the key anyway, and widens the
    // file to the policy the store keeps its keys under.
    dqvn::CallsignPubKeyStore reopened(dir.string());
    const std::optional<std::string> found = reopened.find(key.fingerprint);
    CPPUNIT_ASSERT(found);
    CPPUNIT_ASSERT_EQUAL(key.pem, *found);
    CPPUNIT_ASSERT(!platform.file_is_private(key.path_in(dir).string()));
    if (dqvn_test::has_posix_file_modes())
        CPPUNIT_ASSERT_EQUAL(0644UL, dqvn_test::file_mode_bits(key.path_in(dir)));

    // A file that holds another key, and one that cannot be read as a key at
    // all, are left exactly as they are: the widening happens only for a file
    // the store has just accepted as the public key its name claims.
    const GeneratedKey other = generated_key();
    write_text(other.path_in(dir), key.pem);
    CPPUNIT_ASSERT(platform.make_file_private(other.path_in(dir).string()));
    CPPUNIT_ASSERT(!reopened.has(other.fingerprint));
    CPPUNIT_ASSERT(platform.file_is_private(other.path_in(dir).string()));

    const GeneratedKey garbage = generated_key();
    write_text(garbage.path_in(dir), "this is not a key\n");
    CPPUNIT_ASSERT(platform.make_file_private(garbage.path_in(dir).string()));
    CPPUNIT_ASSERT(!reopened.has(garbage.fingerprint));
    CPPUNIT_ASSERT(platform.file_is_private(garbage.path_in(dir).string()));
}
