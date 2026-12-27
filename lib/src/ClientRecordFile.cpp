// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "ClientRecordFile.h"

#include "Bytes.h"
#include "JsonParse.h"
#include "Log.h"
#include "Platform.h"
#include "crypto/Sha256.h"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace dqvn
{
    namespace client_record
    {
        namespace
        {
            void
            require_root(const std::string& root)
            {
                if (root.empty()) {
                    throw std::invalid_argument(
                        "ClientRecordFile: empty store root: an empty root would put records "
                        "in the working directory");
                }
            }

            // The three single-nibble directory components and the file name of
            // a record's relative path, after the digest has been validated.
            std::string
            record_file_name(const std::string& digest)
            {
                return digest.substr(3) + ".json";
            }

            // A record data file's name: ends in ".json", is not hidden (the
            // POSIX temporary files from write_file_atomic() begin with '.'),
            // and does not look like a temporary (an embedded ".tmp").
            bool
            is_record_file_name(const std::string& name)
            {
                static const std::string kSuffix = ".json";
                if (name.size() <= kSuffix.size())
                    return false;
                if (name[0] == '.')
                    return false;
                if (name.compare(name.size() - kSuffix.size(), kSuffix.size(), kSuffix) != 0)
                    return false;
                if (name.find(".tmp") != std::string::npos)
                    return false;
                return true;
            }

            void
            scan_directory(const fs::path& dir, std::vector<std::string>& paths)
            {
                std::error_code ec;
                fs::directory_iterator it(dir, ec);
                if (ec) {
                    throw std::runtime_error(
                        "ClientRecordFile: cannot scan " + dir.string() + ": " + ec.message());
                }
                const fs::directory_iterator end;
                while (it != end) {
                    const fs::directory_entry entry = *it;
                    const fs::file_status status = entry.symlink_status(ec);
                    if (ec) {
                        throw std::runtime_error("ClientRecordFile: cannot inspect "
                                                 + entry.path().string() + ": " + ec.message());
                    }
                    if (fs::is_symlink(status)) {
                        // The store creates its own directories and files; a
                        // link where one belongs is not record data and is not
                        // followed (a directory link could also form a cycle).
                    } else if (fs::is_directory(status)) {
                        scan_directory(entry.path(), paths);
                    } else if (fs::is_regular_file(status)
                               && is_record_file_name(entry.path().filename().string())) {
                        paths.push_back(entry.path().string());
                    }

                    it.increment(ec);
                    if (ec) {
                        throw std::runtime_error(
                            "ClientRecordFile: cannot scan " + dir.string() + ": "
                            + ec.message());
                    }
                }
            }

            [[noreturn]] void
            fail_field(const std::string& path,
                       const char* field,
                       const std::string& detail)
            {
                throw std::runtime_error(
                    path + ": field \"" + std::string(field) + "\" " + detail);
            }

            const nlohmann::json&
            find_field(const nlohmann::json& parent,
                       const char* field,
                       const std::string& path)
            {
                if (!parent.is_object())
                    throw std::runtime_error(path + ": expected a JSON object");
                const auto it = parent.find(field);
                if (it == parent.end())
                    fail_field(path, field, "is missing");
                return *it;
            }
        }

        bool
        is_hex_digest(const std::string& digest)
        {
            if (digest.size() != 64)
                return false;
            for (const char c : digest) {
                const bool digit = c >= '0' && c <= '9';
                const bool lower = c >= 'a' && c <= 'f';
                if (!digit && !lower)
                    return false;
            }
            return true;
        }

        void
        require_hex_digest(const std::string& digest)
        {
            if (!is_hex_digest(digest)) {
                throw std::invalid_argument(
                    "ClientRecordFile: invalid record ID \"" + digest
                    + "\": expected exactly 64 lowercase hexadecimal digits");
            }
        }

        std::string
        sha256_hex(const std::string& data)
        {
            return Bytes::to_hex(crypto::Sha256::hash(Bytes::from_string(data)));
        }

        std::string
        record_relative_path(const std::string& digest)
        {
            require_hex_digest(digest);

            fs::path relative;
            relative /= std::string(1, digest[0]);
            relative /= std::string(1, digest[1]);
            relative /= std::string(1, digest[2]);
            relative /= record_file_name(digest);
            return relative.string();
        }

        std::string
        record_path(const std::string& root, const std::string& digest)
        {
            require_root(root);
            return (fs::path(root) / record_relative_path(digest)).string();
        }

        void
        ensure_record_directory(const std::string& root, const std::string& digest)
        {
            require_root(root);
            require_hex_digest(digest);

            const Platform& platform = Platform::instance();
            platform.create_private_directory(root);

            fs::path dir(root);
            dir /= std::string(1, digest[0]);
            platform.create_private_directory(dir.string());
            dir /= std::string(1, digest[1]);
            platform.create_private_directory(dir.string());
            dir /= std::string(1, digest[2]);
            platform.create_private_directory(dir.string());
        }

        void
        write_record_file(const std::string& root,
                          const std::string& digest,
                          const std::string& text)
        {
            ensure_record_directory(root, digest);
            Platform::instance().write_file_atomic(record_path(root, digest), text);
        }

        void
        write_json_record(const std::string& root,
                          const std::string& digest,
                          const nlohmann::json& value)
        {
            write_record_file(root, digest, compact_json(value));
        }

        bool
        remove_record_file(const std::string& root, const std::string& digest)
        {
            const std::string path = record_path(root, digest);
            std::error_code ec;
            const bool removed = fs::remove(path, ec);
            if (ec) {
                throw std::runtime_error(
                    "ClientRecordFile: cannot remove " + path + ": " + ec.message());
            }
            return removed;
        }

        std::string
        compact_json(const nlohmann::json& value)
        {
            return value.dump();
        }

        nlohmann::json
        parse_json(const std::string& text, const std::string& path)
        {
            try {
                return parse_json_bounded(text);
            } catch (const nlohmann::json::exception& e) {
                throw std::runtime_error(path + ": invalid JSON: " + e.what());
            }
        }

        std::string
        read_file_bounded(const std::string& path, std::size_t max_bytes)
        {
            // Reject anything that is not a regular file before opening it, for
            // the same reasons as dqvn::read_file(): a directory opens for
            // reading on POSIX, and a FIFO or device could block.
            std::error_code ec;
            const fs::file_status status = fs::status(path, ec);
            if (status.type() == fs::file_type::not_found) {
                throw std::runtime_error(
                    "ClientRecordFile: cannot open " + path + " for reading");
            }
            if (ec) {
                throw std::runtime_error(
                    "ClientRecordFile: cannot stat " + path + ": " + ec.message());
            }
            if (!fs::is_regular_file(status))
                throw std::runtime_error("ClientRecordFile: not a regular file: " + path);

            std::ifstream in(path, std::ios::binary);
            if (!in)
                throw std::runtime_error(
                    "ClientRecordFile: cannot open " + path + " for reading");

            std::string contents;
            char buffer[4096];
            while (in.read(buffer, static_cast<std::streamsize>(sizeof(buffer)))) {
                const std::size_t got = static_cast<std::size_t>(in.gcount());
                if (contents.size() + got > max_bytes) {
                    throw std::runtime_error(
                        "ClientRecordFile: " + path + " exceeds the "
                        + std::to_string(max_bytes) + "-byte read limit");
                }
                contents.append(buffer, got);
            }
            const std::size_t got = static_cast<std::size_t>(in.gcount());
            if (contents.size() + got > max_bytes) {
                throw std::runtime_error(
                    "ClientRecordFile: " + path + " exceeds the "
                    + std::to_string(max_bytes) + "-byte read limit");
            }
            contents.append(buffer, got);
            if (in.bad() || (in.fail() && !in.eof()))
                throw std::runtime_error("ClientRecordFile: failed to read " + path);
            return contents;
        }

        nlohmann::json
        read_json_file(const std::string& path, std::size_t max_bytes)
        {
            return parse_json(read_file_bounded(path, max_bytes), path);
        }

        std::vector<std::string>
        scan_record_files(const std::string& root)
        {
            require_root(root);

            std::error_code ec;
            const fs::file_status status = fs::status(root, ec);
            if (status.type() == fs::file_type::not_found)
                return std::vector<std::string>();
            if (ec) {
                throw std::runtime_error(
                    "ClientRecordFile: cannot stat " + root + ": " + ec.message());
            }
            if (!fs::is_directory(status))
                throw std::runtime_error("ClientRecordFile: not a directory: " + root);

            std::vector<std::string> paths;
            scan_directory(root, paths);
            std::sort(paths.begin(), paths.end());
            return paths;
        }

        const nlohmann::json&
        require_object_value(const nlohmann::json& value,
                             const char* field,
                             const std::string& path)
        {
            if (!value.is_object())
                fail_field(path, field, "must be an object");
            return value;
        }

        std::string
        require_string_value(const nlohmann::json& value,
                             const char* field,
                             const std::string& path)
        {
            if (!value.is_string())
                fail_field(path, field, "must be a string");
            return value.get<std::string>();
        }

        int64_t
        require_integer_value(const nlohmann::json& value,
                              const char* field,
                              const std::string& path)
        {
            if (value.type() == nlohmann::json::value_t::number_integer)
                return value.get<int64_t>();
            if (value.type() == nlohmann::json::value_t::number_unsigned) {
                const uint64_t u = value.get<uint64_t>();
                if (u > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
                    fail_field(path, field, "is out of range for a signed integer");
                return static_cast<int64_t>(u);
            }
            fail_field(path, field, "must be an integer");
        }

        bool
        require_bool_value(const nlohmann::json& value,
                           const char* field,
                           const std::string& path)
        {
            if (!value.is_boolean())
                fail_field(path, field, "must be a boolean");
            return value.get<bool>();
        }

        const nlohmann::json&
        require_object_field(const nlohmann::json& parent,
                             const char* field,
                             const std::string& path)
        {
            return require_object_value(find_field(parent, field, path), field, path);
        }

        const nlohmann::json&
        require_array_field(const nlohmann::json& parent,
                            const char* field,
                            const std::string& path)
        {
            const nlohmann::json& value = find_field(parent, field, path);
            if (!value.is_array())
                fail_field(path, field, "must be an array");
            return value;
        }

        std::string
        require_string_field(const nlohmann::json& parent,
                             const char* field,
                             const std::string& path)
        {
            return require_string_value(find_field(parent, field, path), field, path);
        }

        int64_t
        require_integer_field(const nlohmann::json& parent,
                              const char* field,
                              const std::string& path)
        {
            return require_integer_value(find_field(parent, field, path), field, path);
        }

        bool
        require_bool_field(const nlohmann::json& parent,
                           const char* field,
                           const std::string& path)
        {
            return require_bool_value(find_field(parent, field, path), field, path);
        }

        std::optional<std::string>
        optional_string_field(const nlohmann::json& parent,
                              const char* field,
                              const std::string& path)
        {
            if (!parent.is_object())
                throw std::runtime_error(path + ": expected a JSON object");
            const auto it = parent.find(field);
            if (it == parent.end() || it->is_null())
                return std::nullopt;
            return require_string_value(*it, field, path);
        }

        std::optional<int64_t>
        optional_integer_field(const nlohmann::json& parent,
                               const char* field,
                               const std::string& path)
        {
            if (!parent.is_object())
                throw std::runtime_error(path + ": expected a JSON object");
            const auto it = parent.find(field);
            if (it == parent.end() || it->is_null())
                return std::nullopt;
            return require_integer_value(*it, field, path);
        }

        RecordStoreLock::RecordStoreLock(const std::string& root)
        {
            require_root(root);
            lock_path_ = (fs::path(root) / "writer.lock").string();

            // The root is a store directory and must be owner-only before the
            // lock file is opened: open_for_append() creates missing parents
            // with the ordinary mode, so create it privately first.
            Platform::instance().create_private_directory(root);

            std::unique_ptr<PlatformFile> handle =
                Platform::instance().open_for_append(lock_path_);
            handle->lock();
            file_ = std::move(handle);
        }

        RecordStoreLock::~RecordStoreLock()
        {
            if (!file_)
                return;
            try {
                file_->unlock();
            } catch (const std::exception& e) {
                Log::warn() << "ClientRecordFile: cannot release " << lock_path_ << ": "
                            << e.what();
            }
        }
    }
}
