// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the shared client record-file helpers in
// lib/src/ClientRecordFile.cpp (docs/client-persistence.md, IP2): nibble path
// construction, owner-only directory and file writes, deterministic JSON
// serialization, strict field readers, bounded reads, directory scanning,
// removal, and the advisory store lock.
//
// Every test uses a scratch directory made with dqvn_test::TempDir so two
// users on one host, or two runs at once, never clash.  Permission assertions
// are POSIX-only and go through the test support layer.

#include <algorithm>
#include <cstddef>
#include <iterator>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "ClientRecordFile.h"
#include "Platform.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>
#include <nlohmann/json.hpp>

namespace fs = std::filesystem;
namespace cr = dqvn::client_record;

namespace
{
    void
    write_text(const fs::path& path, const std::string& text)
    {
        std::ofstream out(path, std::ios::binary);
        out << text;
    }

    std::string
    read_text(const fs::path& path)
    {
        std::ifstream in(path, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    }

    // A valid record ID: 64 lowercase hex digits starting with `prefix`, padded
    // with a repeating digit, so tests can build distinct IDs easily.
    std::string
    make_digest(const std::string& prefix, char fill = '0')
    {
        std::string digest = prefix;
        while (digest.size() < 64)
            digest += fill;
        return digest;
    }

    // True when the exception message names `path`.
    bool
    error_names_path(const std::exception& e, const std::string& path)
    {
        return std::string(e.what()).find(path) != std::string::npos;
    }
}

class ClientRecordFileSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientRecordFileSuite);
    CPPUNIT_TEST(testIsHexDigest);
    CPPUNIT_TEST(testRecordPathLayout);
    CPPUNIT_TEST(testSha256HexKnownVectors);
    CPPUNIT_TEST(testWriteRecordFileContentAndPermissions);
    CPPUNIT_TEST(testJsonSerializationAndParseErrors);
    CPPUNIT_TEST(testReadFileBounded);
    CPPUNIT_TEST(testStrictFieldReaders);
    CPPUNIT_TEST(testScanRecordFiles);
    CPPUNIT_TEST(testRemoveRecordFile);
    CPPUNIT_TEST(testRecordStoreLock);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testIsHexDigest();
    void testRecordPathLayout();
    void testSha256HexKnownVectors();
    void testWriteRecordFileContentAndPermissions();
    void testJsonSerializationAndParseErrors();
    void testReadFileBounded();
    void testStrictFieldReaders();
    void testScanRecordFiles();
    void testRemoveRecordFile();
    void testRecordStoreLock();

private:
    std::unique_ptr<dqvn_test::TempDir> dir_;

    fs::path scratch_dir() const
    {
        return dir_->path();
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientRecordFileSuite);

void
ClientRecordFileSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-record-file-test-");
}

void
ClientRecordFileSuite::tearDown()
{
    dir_.reset();
}

void
ClientRecordFileSuite::testIsHexDigest()
{
    const std::string good = make_digest("0123456789abcdef");
    CPPUNIT_ASSERT(cr::is_hex_digest(good));
    CPPUNIT_ASSERT_NO_THROW(cr::require_hex_digest(good));

    CPPUNIT_ASSERT(!cr::is_hex_digest(""));
    CPPUNIT_ASSERT(!cr::is_hex_digest(make_digest("0").substr(0, 63)));
    CPPUNIT_ASSERT(!cr::is_hex_digest(good + "0"));
    CPPUNIT_ASSERT(!cr::is_hex_digest(make_digest("0123456789ABCDEF")));
    CPPUNIT_ASSERT(!cr::is_hex_digest(make_digest("0123456789abcdeg")));
    CPPUNIT_ASSERT(!cr::is_hex_digest(make_digest("0123456789abcde ")));

    CPPUNIT_ASSERT_THROW(cr::require_hex_digest(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(cr::require_hex_digest(make_digest("ABC")),
                         std::invalid_argument);
}

void
ClientRecordFileSuite::testRecordPathLayout()
{
    const std::string digest = make_digest("8f3a91", 'b');
    const fs::path expected =
        fs::path("root") / "8" / "f" / "3" / (digest.substr(3) + ".json");
    CPPUNIT_ASSERT_EQUAL(expected.string(), cr::record_path("root", digest));
    const fs::path expected_relative =
        fs::path("8") / "f" / "3" / (digest.substr(3) + ".json");
    CPPUNIT_ASSERT_EQUAL(expected_relative.string(), cr::record_relative_path(digest));

    // The full 64-char digest does not appear as the file name: the leading
    // three nibbles are the directory levels.
    const fs::path full = cr::record_path("root", digest);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(61 + 5),
                         full.filename().string().size());

    CPPUNIT_ASSERT_THROW(cr::record_path("", digest), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(cr::record_path("root", "not-a-digest"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(cr::record_relative_path(make_digest("A")),
                         std::invalid_argument);
}

void
ClientRecordFileSuite::testSha256HexKnownVectors()
{
    // Standard SHA-256 vectors.
    CPPUNIT_ASSERT_EQUAL(
        std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        cr::sha256_hex("abc"));
    CPPUNIT_ASSERT_EQUAL(
        std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        cr::sha256_hex(""));
    CPPUNIT_ASSERT_EQUAL(
        std::string("d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"),
        cr::sha256_hex("The quick brown fox jumps over the lazy dog"));
    CPPUNIT_ASSERT(cr::is_hex_digest(cr::sha256_hex("abc")));
}

void
ClientRecordFileSuite::testWriteRecordFileContentAndPermissions()
{
    const fs::path root = scratch_dir() / "qsos";
    const std::string digest = make_digest("abcdef", '1');
    const std::string path = cr::record_path(root.string(), digest);

    CPPUNIT_ASSERT(!fs::exists(path));
    cr::write_record_file(root.string(), digest, "first");
    CPPUNIT_ASSERT(fs::exists(path));
    CPPUNIT_ASSERT_EQUAL(std::string("first"), read_text(path));

    // An update replaces the whole file atomically.
    cr::write_record_file(root.string(), digest, "second");
    CPPUNIT_ASSERT_EQUAL(std::string("second"), read_text(path));

    if (dqvn_test::has_posix_file_modes()) {
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0700),
                             dqvn_test::file_mode_bits(root));
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0700),
                             dqvn_test::file_mode_bits(root / "a"));
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0700),
                             dqvn_test::file_mode_bits(root / "a" / "b"));
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0700),
                             dqvn_test::file_mode_bits(root / "a" / "b" / "c"));
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0600),
                             dqvn_test::file_mode_bits(path));
    }

    const std::string second_digest = make_digest("fedcba", '2');
    cr::write_record_file(root.string(), second_digest, "other");
    CPPUNIT_ASSERT_EQUAL(std::string("second"), read_text(path));

    CPPUNIT_ASSERT_THROW(cr::write_record_file("", digest, "x"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(cr::write_record_file(root.string(), "bad", "x"),
                         std::invalid_argument);
}

void
ClientRecordFileSuite::testJsonSerializationAndParseErrors()
{
    nlohmann::json value;
    value["b"] = 2;
    value["a"] = nlohmann::json::array({"x", 1, true});
    value["nested"] = nlohmann::json::object({{"z", nullptr}, {"y", "v"}});

    const std::string compact = cr::compact_json(value);
    CPPUNIT_ASSERT_EQUAL(std::string("{\"a\":[\"x\",1,true],\"b\":2,"
                                      "\"nested\":{\"y\":\"v\",\"z\":null}}"),
                         compact);
    CPPUNIT_ASSERT_EQUAL(compact, cr::compact_json(nlohmann::json::parse(compact)));

    const fs::path root = scratch_dir() / "json";
    const std::string digest = make_digest("1234", 'a');
    cr::write_json_record(root.string(), digest, value);
    const std::string path = cr::record_path(root.string(), digest);
    CPPUNIT_ASSERT_EQUAL(compact, read_text(path));
    CPPUNIT_ASSERT(cr::read_json_file(path) == value);

    const fs::path bad = scratch_dir() / "bad.json";
    write_text(bad, "{\"a\": ");
    try {
        cr::parse_json(read_text(bad), bad.string());
        CPPUNIT_ASSERT_MESSAGE("malformed JSON should throw", false);
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT(error_names_path(e, bad.string()));
    }
}

void
ClientRecordFileSuite::testReadFileBounded()
{
    const fs::path root = scratch_dir() / "bounded";
    const fs::path path = root / "record.json";
    fs::create_directories(root);
    write_text(path, "0123456789");

    CPPUNIT_ASSERT_EQUAL(std::string("0123456789"), cr::read_file_bounded(path.string()));
    CPPUNIT_ASSERT_EQUAL(std::string("0123456789"),
                         cr::read_file_bounded(path.string(), 10));

    try {
        cr::read_file_bounded(path.string(), 9);
        CPPUNIT_ASSERT_MESSAGE("oversized read should throw", false);
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT(error_names_path(e, path.string()));
    }

    // Missing file and directory are refused, naming the path.
    const fs::path missing = root / "missing.json";
    try {
        cr::read_file_bounded(missing.string());
        CPPUNIT_ASSERT_MESSAGE("missing file should throw", false);
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT(error_names_path(e, missing.string()));
    }
    try {
        cr::read_file_bounded(root.string());
        CPPUNIT_ASSERT_MESSAGE("directory read should throw", false);
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT(error_names_path(e, root.string()));
    }

    // An empty file reads as empty, not an error.
    const fs::path empty = root / "empty.json";
    write_text(empty, "");
    CPPUNIT_ASSERT_EQUAL(std::string(), cr::read_file_bounded(empty.string(), 0));
}

void
ClientRecordFileSuite::testStrictFieldReaders()
{
    const std::string path = "/some/store/record.json";
    nlohmann::json obj = nlohmann::json::object();
    obj["name"] = "K1ABC";
    obj["count"] = 42;
    obj["flag"] = true;
    obj["obj"] = nlohmann::json::object({{"k", "v"}});
    obj["arr"] = nlohmann::json::array({1, 2});
    obj["nothing"] = nullptr;
    obj["bad"] = "text";

    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), cr::require_string_field(obj, "name", path));
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(42),
                         cr::require_integer_field(obj, "count", path));
    CPPUNIT_ASSERT(cr::require_bool_field(obj, "flag", path));
    CPPUNIT_ASSERT_EQUAL(std::string("v"),
                         cr::require_string_field(cr::require_object_field(obj, "obj", path),
                                                  "k", path));
    const nlohmann::json& arr = cr::require_array_field(obj, "arr", path);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), arr.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1),
                         cr::require_integer_value(arr[0], "arr[0]", path));

    CPPUNIT_ASSERT(!cr::optional_string_field(obj, "missing", path).has_value());
    CPPUNIT_ASSERT(!cr::optional_string_field(obj, "nothing", path).has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"),
                         cr::optional_string_field(obj, "name", path).value());
    CPPUNIT_ASSERT(!cr::optional_integer_field(obj, "nothing", path).has_value());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(42),
                         cr::optional_integer_field(obj, "count", path).value());

    // Wrong types, missing required fields and nulls report the path and field.
    try {
        cr::require_string_field(obj, "count", path);
        CPPUNIT_ASSERT_MESSAGE("wrong type should throw", false);
    } catch (const std::runtime_error& e) {
        const std::string msg = e.what();
        CPPUNIT_ASSERT(msg.find(path) != std::string::npos);
        CPPUNIT_ASSERT(msg.find("count") != std::string::npos);
    }
    CPPUNIT_ASSERT_THROW(cr::require_string_field(obj, "missing", path), std::runtime_error);
    CPPUNIT_ASSERT_THROW(cr::require_string_field(obj, "nothing", path), std::runtime_error);
    CPPUNIT_ASSERT_THROW(cr::require_integer_field(obj, "bad", path), std::runtime_error);
    CPPUNIT_ASSERT_THROW(cr::require_bool_field(obj, "bad", path), std::runtime_error);
    CPPUNIT_ASSERT_THROW(cr::require_object_field(obj, "bad", path), std::runtime_error);
    CPPUNIT_ASSERT_THROW(cr::require_array_field(obj, "bad", path), std::runtime_error);
    CPPUNIT_ASSERT_THROW(cr::require_integer_field(obj, "name", path), std::runtime_error);
    CPPUNIT_ASSERT_THROW(cr::optional_string_field(obj, "flag", path), std::runtime_error);
    CPPUNIT_ASSERT_THROW(cr::optional_integer_field(obj, "bad", path), std::runtime_error);
    CPPUNIT_ASSERT_THROW(cr::require_string_field(nlohmann::json::array(), "name", path),
                         std::runtime_error);

    // A JSON float is not an integer.
    nlohmann::json floating = nlohmann::json::object({{"x", 1.5}});
    CPPUNIT_ASSERT_THROW(cr::require_integer_field(floating, "x", path), std::runtime_error);
}

void
ClientRecordFileSuite::testScanRecordFiles()
{
    const fs::path root = scratch_dir() / "scan";
    const std::string d1 = make_digest("0001", 'a');
    const std::string d2 = make_digest("1f20", 'b');
    const std::string d3 = make_digest("ff31", 'c');
    cr::write_json_record(root.string(), d1, nlohmann::json::object({{"id", 1}}));
    cr::write_json_record(root.string(), d2, nlohmann::json::object({{"id", 2}}));
    cr::write_json_record(root.string(), d3, nlohmann::json::object({{"id", 3}}));

    // Non-record and temporary files are ignored.
    write_text(root / "stray.txt", "x");
    write_text(root / "notes.json.tmp", "x");
    write_text(root / ".dqvn-tmp-abc123", "x");
    write_text(root / ".hidden.json", "x");
    write_text(root / "f" / "f" / "3" / "junk.txt", "x");
    write_text(root / "f" / "f" / "3" / ".tmpfile.json", "x");

    std::vector<std::string> found = cr::scan_record_files(root.string());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), found.size());
    const std::vector<std::string> expected = {
        cr::record_path(root.string(), d1),
        cr::record_path(root.string(), d2),
        cr::record_path(root.string(), d3),
    };
    std::vector<std::string> sorted_expected = expected;
    std::sort(sorted_expected.begin(), sorted_expected.end());
    for (std::size_t i = 0; i < sorted_expected.size(); ++i)
        CPPUNIT_ASSERT_EQUAL(sorted_expected[i], found[i]);

    // A missing root is an empty store, not an error.
    CPPUNIT_ASSERT(cr::scan_record_files((scratch_dir() / "absent").string()).empty());

    // A root that is a regular file cannot be scanned.
    const fs::path file_root = scratch_dir() / "notadir";
    write_text(file_root, "x");
    try {
        cr::scan_record_files(file_root.string());
        CPPUNIT_ASSERT_MESSAGE("non-directory root should throw", false);
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT(error_names_path(e, file_root.string()));
    }
    CPPUNIT_ASSERT_THROW(cr::scan_record_files(""), std::invalid_argument);
}

void
ClientRecordFileSuite::testRemoveRecordFile()
{
    const fs::path root = scratch_dir() / "remove";
    const std::string d1 = make_digest("aaaa", '1');
    const std::string d2 = make_digest("bbbb", '2');
    cr::write_record_file(root.string(), d1, "one");
    cr::write_record_file(root.string(), d2, "two");

    const std::string p1 = cr::record_path(root.string(), d1);
    const std::string p2 = cr::record_path(root.string(), d2);
    CPPUNIT_ASSERT(cr::remove_record_file(root.string(), d1));
    CPPUNIT_ASSERT(!fs::exists(p1));
    CPPUNIT_ASSERT(fs::exists(p2));
    CPPUNIT_ASSERT(!cr::remove_record_file(root.string(), d1));
    CPPUNIT_ASSERT_EQUAL(std::string("two"), read_text(p2));

    CPPUNIT_ASSERT_THROW(cr::remove_record_file(root.string(), "bad"),
                         std::invalid_argument);
}

void
ClientRecordFileSuite::testRecordStoreLock()
{
    const fs::path root = scratch_dir() / "lockstore";
    const fs::path lock_path = root / "writer.lock";

    std::unique_ptr<cr::RecordStoreLock> held =
        std::make_unique<cr::RecordStoreLock>(root.string());
    CPPUNIT_ASSERT(fs::exists(lock_path));
    if (dqvn_test::has_posix_file_modes()) {
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0700),
                             dqvn_test::file_mode_bits(root));
    }

    // A second handle cannot take the lock while the guard holds it.
    std::unique_ptr<dqvn::PlatformFile> probe =
        dqvn::Platform::instance().open_for_append(lock_path.string());
    CPPUNIT_ASSERT(!probe->try_lock());
    probe.reset();

    held.reset();

    // Once the guard is destroyed the lock is released and can be taken.
    probe = dqvn::Platform::instance().open_for_append(lock_path.string());
    CPPUNIT_ASSERT(probe->try_lock());
    probe->unlock();
    probe.reset();

    // The lock file persists; a fresh guard reacquires it, and the empty root
    // is refused before anything is created.
    CPPUNIT_ASSERT_THROW(cr::RecordStoreLock(""), std::invalid_argument);
    std::unique_ptr<cr::RecordStoreLock> again =
        std::make_unique<cr::RecordStoreLock>(root.string());
    again.reset();
}
