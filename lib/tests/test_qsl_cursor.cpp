// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the persisted per-node QSL catch-up cursor store and the
// QslNotice payload updatedAt metadata (T60, docs/m6-plan.md sections 9.4 and
// 10): monotonic per-node cursors, reload, missing/corrupt file handling,
// validation, owner-only permissions and notice codec.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>

#include "QslCursorStore.h"
#include "QslRecordStore.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>
#include <nlohmann/json.hpp>

namespace fs = std::filesystem;

namespace
{

std::string
read_text(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

} // namespace

class QslCursorStoreSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslCursorStoreSuite);
    CPPUNIT_TEST(testCursorAdvanceAndReload);
    CPPUNIT_TEST(testPerNodeIsolationAndValidation);
    CPPUNIT_TEST(testCorruptFileAndPermissions);
    CPPUNIT_TEST(testNoticeUpdatedAtCodec);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testCursorAdvanceAndReload();
    void testPerNodeIsolationAndValidation();
    void testCorruptFileAndPermissions();
    void testNoticeUpdatedAtCodec();

private:
    std::unique_ptr<dqvn_test::TempDir> dir_;

    fs::path qsls_dir() const
    {
        return dir_->path() / "client" / "qsls";
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslCursorStoreSuite);

void
QslCursorStoreSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-qsl-cursor-test-");
}

void
QslCursorStoreSuite::tearDown()
{
    dir_.reset();
}

void
QslCursorStoreSuite::testCursorAdvanceAndReload()
{
    const std::string root = qsls_dir().string();
    dqvn::QslCursorStore store(root);
    CPPUNIT_ASSERT_THROW(dqvn::QslCursorStore(""), std::invalid_argument);
    CPPUNIT_ASSERT_EQUAL(root, store.directory());
    CPPUNIT_ASSERT_EQUAL((qsls_dir() / dqvn::QslCursorStore::kFileName).string(),
                         store.path());

    // Reads on a missing file are empty and create nothing.
    CPPUNIT_ASSERT(!store.cursor_for_node("N_alpha1").has_value());
    CPPUNIT_ASSERT(store.all_cursors().empty());
    CPPUNIT_ASSERT(!fs::exists(qsls_dir()));

    // The first advance writes the file and records the node's cursor.
    CPPUNIT_ASSERT_EQUAL(int64_t(1000),
                         store.advance_cursor("N_alpha1", 1000));
    CPPUNIT_ASSERT(fs::exists(store.path()));
    CPPUNIT_ASSERT_EQUAL(int64_t(1000),
                         *store.cursor_for_node("N_alpha1"));
    const nlohmann::json content =
        nlohmann::json::parse(read_text(store.path()));
    CPPUNIT_ASSERT_EQUAL(std::string(dqvn::QslCursorStore::kFormat),
                         content.at("format").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(dqvn::QslCursorStore::kVersion,
                         content.at("version").get<int>());
    CPPUNIT_ASSERT_EQUAL(int64_t(1000),
                         content.at("nodes").at("N_alpha1").get<int64_t>());

    // A lower or equal timestamp never moves the cursor backward or rewrites.
    const std::string before = read_text(store.path());
    CPPUNIT_ASSERT_EQUAL(int64_t(1000),
                         store.advance_cursor("N_alpha1", 500));
    CPPUNIT_ASSERT_EQUAL(int64_t(1000),
                         store.advance_cursor("N_alpha1", 1000));
    CPPUNIT_ASSERT_EQUAL(before, read_text(store.path()));

    CPPUNIT_ASSERT_EQUAL(int64_t(2000),
                         store.advance_cursor("N_alpha1", 2000));
    CPPUNIT_ASSERT_EQUAL(int64_t(2000),
                         store.advance_cursor("N_alpha1", 1500));

    // A second store instance reads the persisted state.
    dqvn::QslCursorStore reopened(root);
    CPPUNIT_ASSERT_EQUAL(int64_t(2000),
                         *reopened.cursor_for_node("N_alpha1"));
}

void
QslCursorStoreSuite::testPerNodeIsolationAndValidation()
{
    dqvn::QslCursorStore store(qsls_dir().string());
    store.advance_cursor("N_alpha1", 1000);
    store.advance_cursor("N_beta1", 2500);

    CPPUNIT_ASSERT_EQUAL(int64_t(1000),
                         *store.cursor_for_node("N_alpha1"));
    CPPUNIT_ASSERT_EQUAL(int64_t(2500),
                         *store.cursor_for_node("N_beta1"));
    CPPUNIT_ASSERT(!store.cursor_for_node("N_gamma1").has_value());

    const std::map<std::string, int64_t> all = store.all_cursors();
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), all.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(1000), all.at("N_alpha1"));
    CPPUNIT_ASSERT_EQUAL(int64_t(2500), all.at("N_beta1"));

    // Invalid node ids and non-positive timestamps are refused.
    CPPUNIT_ASSERT_THROW(store.advance_cursor("not-a-node", 10),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(store.advance_cursor("C_client1", 10),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(store.advance_cursor("N_alpha1", 0),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(store.advance_cursor("N_alpha1", -5),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(store.cursor_for_node("bad"),
                         std::invalid_argument);
}

void
QslCursorStoreSuite::testCorruptFileAndPermissions()
{
    const std::string root = qsls_dir().string();
    dqvn::QslCursorStore store(root);
    store.advance_cursor("N_alpha1", 1000);
    const fs::path path = store.path();

    if (dqvn_test::has_posix_file_modes()) {
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0700),
                             dqvn_test::file_mode_bits(qsls_dir()));
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0600),
                             dqvn_test::file_mode_bits(path));
    }

    // A corrupt file is reported with its path and left untouched.
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out << "{broken";
    }
    try {
        store.cursor_for_node("N_alpha1");
        CPPUNIT_FAIL("corrupt cursor file was read");
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT(std::string(e.what()).find(path.string())
                       != std::string::npos);
    }
    try {
        store.advance_cursor("N_alpha1", 2000);
        CPPUNIT_FAIL("advance on corrupt cursor file succeeded");
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT(std::string(e.what()).find(path.string())
                       != std::string::npos);
    }
    CPPUNIT_ASSERT_EQUAL(std::string("{broken"), read_text(path));

    // A structurally invalid file is also rejected.
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out << nlohmann::json({
                    {"format", dqvn::QslCursorStore::kFormat},
                    {"version", 2},
                    {"nodes", nlohmann::json::object()}
                }).dump();
    }
    CPPUNIT_ASSERT_THROW(store.cursor_for_node("N_alpha1"),
                         std::runtime_error);
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out << nlohmann::json({
                    {"format", dqvn::QslCursorStore::kFormat},
                    {"version", dqvn::QslCursorStore::kVersion},
                    {"nodes", {{"N_alpha1", 0}}}
                }).dump();
    }
    CPPUNIT_ASSERT_THROW(store.cursor_for_node("N_alpha1"),
                         std::runtime_error);
}

void
QslCursorStoreSuite::testNoticeUpdatedAtCodec()
{
    dqvn::QslNotice notice;
    notice.msgId = "M_notice";
    notice.sourceNodeId = "N_alpha1";
    notice.issuedAt = 100;
    notice.updatedAt = 200;
    notice.receivedAt = 101;
    const nlohmann::json j = notice.to_json();
    CPPUNIT_ASSERT_EQUAL(int64_t(200), j.at("updatedAt").get<int64_t>());
    const dqvn::QslNotice parsed = dqvn::QslNotice::from_json(j);
    CPPUNIT_ASSERT(parsed.updatedAt.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(200), *parsed.updatedAt);

    // A notice from a node-to-node frame that carried no updatedAt
    // round-trips with the field absent.
    nlohmann::json without_updated_at = j;
    without_updated_at.erase("updatedAt");
    const dqvn::QslNotice no_updated_at =
        dqvn::QslNotice::from_json(without_updated_at);
    CPPUNIT_ASSERT(!no_updated_at.updatedAt.has_value());
    CPPUNIT_ASSERT(!no_updated_at.to_json().contains("updatedAt"));

    // A non-positive updatedAt is invalid.
    nlohmann::json bad = j;
    bad["updatedAt"] = 0;
    CPPUNIT_ASSERT_THROW(dqvn::QslNotice::from_json(bad),
                         std::runtime_error);
}
