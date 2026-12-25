// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "QslCursorStore.h"

#include "ClientRecordFile.h"
#include "Identity.h"
#include "Log.h"
#include "Platform.h"

#include <filesystem>
#include <limits>
#include <map>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

#include <nlohmann/json.hpp>

namespace fs = std::filesystem;

namespace dqvn
{

namespace
{

constexpr std::size_t kMaxCursorFileBytes = 1024u * 1024u;

void
require_node_id(const std::string& node_id, const char* where)
{
    if (!is_valid_node_id(node_id)) {
        throw std::invalid_argument(
            std::string(where) + ": invalid node id \"" + node_id
            + "\" (expected N_...)");
    }
}

std::map<std::string, int64_t>
parse_cursor_file(const std::string& path)
{
    const nlohmann::json j =
        client_record::read_json_file(path, kMaxCursorFileBytes);
    if (!j.is_object())
        throw std::runtime_error(path + ": expected a JSON object");
    const std::string format = client_record::require_string_field(
        j, "format", path);
    if (format != QslCursorStore::kFormat) {
        throw std::runtime_error(
            path + ": field \"format\" must be \"" + QslCursorStore::kFormat
            + "\"");
    }
    const int64_t version =
        client_record::require_integer_field(j, "version", path);
    if (version != QslCursorStore::kVersion) {
        throw std::runtime_error(
            path + ": unsupported version " + std::to_string(version)
            + " (expected " + std::to_string(QslCursorStore::kVersion) + ")");
    }
    const nlohmann::json& nodes =
        client_record::require_object_field(j, "nodes", path);
    std::map<std::string, int64_t> cursors;
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        const std::string& node_id = it.key();
        if (!is_valid_node_id(node_id)) {
            throw std::runtime_error(
                path + ": field \"nodes\" has invalid node id key \""
                + node_id + "\"");
        }
        if (!it.value().is_number_integer()) {
            throw std::runtime_error(
                path + ": field \"nodes." + node_id
                + "\" must be an integer");
        }
        int64_t value = 0;
        if (it.value().is_number_unsigned()) {
            const uint64_t u = it.value().get<uint64_t>();
            if (u == 0
                || u > static_cast<uint64_t>(
                       std::numeric_limits<int64_t>::max())) {
                throw std::runtime_error(
                    path + ": field \"nodes." + node_id
                    + "\" must be a positive timestamp");
            }
            value = static_cast<int64_t>(u);
        } else {
            value = it.value().get<int64_t>();
            if (value <= 0) {
                throw std::runtime_error(
                    path + ": field \"nodes." + node_id
                    + "\" must be a positive timestamp");
            }
        }
        cursors[node_id] = value;
    }
    return cursors;
}

} // namespace

QslCursorStore::QslCursorStore(const std::string& qsls_dir)
    : dir_(qsls_dir)
{
    if (dir_.empty()) {
        throw std::invalid_argument(
            "QslCursorStore: no store directory: an empty directory would put "
            "the cursor file in the working directory");
    }
}

const std::string&
QslCursorStore::directory() const
{
    return dir_;
}

std::string
QslCursorStore::path() const
{
    return (fs::path(dir_) / kFileName).string();
}

std::optional<int64_t>
QslCursorStore::cursor_for_node(const std::string& node_id) const
{
    require_node_id(node_id, "QslCursorStore::cursor_for_node");
    const std::string file_path = path();
    std::error_code ec;
    const fs::file_status status = fs::status(file_path, ec);
    if (status.type() == fs::file_type::not_found)
        return std::nullopt;
    if (ec) {
        throw std::runtime_error(
            "QslCursorStore: cannot stat " + file_path + ": " + ec.message());
    }
    if (!fs::is_regular_file(status))
        throw std::runtime_error(file_path + ": not a regular file");
    const std::map<std::string, int64_t> cursors =
        parse_cursor_file(file_path);
    const auto it = cursors.find(node_id);
    if (it == cursors.end())
        return std::nullopt;
    return it->second;
}

std::map<std::string, int64_t>
QslCursorStore::all_cursors() const
{
    const std::string file_path = path();
    std::error_code ec;
    const fs::file_status status = fs::status(file_path, ec);
    if (status.type() == fs::file_type::not_found)
        return std::map<std::string, int64_t>();
    if (ec) {
        throw std::runtime_error(
            "QslCursorStore: cannot stat " + file_path + ": " + ec.message());
    }
    if (!fs::is_regular_file(status))
        throw std::runtime_error(file_path + ": not a regular file");
    return parse_cursor_file(file_path);
}

int64_t
QslCursorStore::advance_cursor(const std::string& node_id, int64_t updated_at)
{
    require_node_id(node_id, "QslCursorStore::advance_cursor");
    if (updated_at <= 0) {
        throw std::invalid_argument(
            "QslCursorStore::advance_cursor: updatedAt must be positive (got "
            + std::to_string(updated_at) + ")");
    }

    const std::string file_path = path();
    client_record::RecordStoreLock lock(dir_);
    std::map<std::string, int64_t> cursors;
    std::error_code ec;
    const fs::file_status status = fs::status(file_path, ec);
    if (ec && status.type() != fs::file_type::not_found) {
        throw std::runtime_error(
            "QslCursorStore: cannot stat " + file_path + ": " + ec.message());
    }
    const bool exists = status.type() != fs::file_type::not_found;
    if (exists) {
        if (!fs::is_regular_file(status))
            throw std::runtime_error(file_path + ": not a regular file");
        cursors = parse_cursor_file(file_path);
    }
    const auto it = cursors.find(node_id);
    if (it != cursors.end() && it->second >= updated_at)
        return it->second;
    cursors[node_id] = updated_at;

    nlohmann::json nodes = nlohmann::json::object();
    for (const auto& entry : cursors)
        nodes[entry.first] = entry.second;
    nlohmann::json j;
    j["format"] = kFormat;
    j["version"] = kVersion;
    j["nodes"] = std::move(nodes);
    try {
        Platform::instance().create_private_directory(dir_);
        Platform::instance().write_file_atomic(
            file_path, client_record::compact_json(j));
    } catch (const std::exception& e) {
        throw std::runtime_error(
            file_path + ": cannot write cursor file: " + e.what());
    }
    Log::debug() << "QslCursorStore: node " << node_id << " cursor advanced to "
                 << updated_at;
    return updated_at;
}

} // namespace dqvn
