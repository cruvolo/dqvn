// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "ClientCache.h"

#include "Log.h"
#include "Platform.h"
#include "Util.h"

#include <boost/system/error_code.hpp>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <stdexcept>
#include <ctime>
#include <utility>

using dqvn::Log;

namespace dqvn
{

namespace
{

// Deserialize one client entry from JSON.  Missing fields default to
// zero/empty for backward compatibility.
ClientInfo
client_info_from_json(const nlohmann::json& j)
{
    ClientInfo info;
    if (j.contains("id") && !j["id"].is_null())
        info.id = j["id"].get<std::string>();
    if (j.contains("pubkey") && !j["pubkey"].is_null())
        info.pubkey = j["pubkey"].get<std::string>();
    if (j.contains("lastAddress") && !j["lastAddress"].is_null())
        info.lastAddress = j["lastAddress"].get<std::string>();
    if (j.contains("lastMessage") && !j["lastMessage"].is_null())
        info.lastMessage = j["lastMessage"].get<int64_t>();
    return info;
}

// Serialize one client entry to JSON.  Fields are omitted when they hold
// their default value so the on-disk format stays compact.
nlohmann::json
client_info_to_json(const ClientInfo& info)
{
    nlohmann::json j = nlohmann::json::object();
    j["id"] = info.id.empty() ? nullptr : nlohmann::json(info.id);
    j["pubkey"] = info.pubkey.empty() ? nullptr : nlohmann::json(info.pubkey);
    j["lastAddress"] = info.lastAddress.empty()
                           ? nullptr
                           : nlohmann::json(info.lastAddress);
    j["lastMessage"] = info.lastMessage != 0
                           ? nlohmann::json(info.lastMessage)
                           : nullptr;
    return j;
}

} // namespace

std::string
ClientCache::cache_path()
{
    return (std::filesystem::path(dqvn::Platform::instance().config_directory())
            / "client-info.json").string();
}

ClientCache::ClientCache(const std::string& path)
    : path_(path)
{
    load();
}

void
ClientCache::load()
{
    std::error_code ec;
    const bool exists = std::filesystem::exists(path_, ec);
    if (ec) {
        Log::warn() << "ClientCache: cannot check " << path_ << ": "
                    << ec.message()
                    << "; starting with an empty client cache";
        return;
    }
    if (!exists)
        return;  // first run: no cache file yet, nothing to load

    nlohmann::json doc;
    try {
        doc = nlohmann::json::parse(dqvn::read_file(path_));
    } catch (const std::exception& e) {
        Log::warn() << "ClientCache: cannot parse " << path_ << ": "
                    << e.what()
                    << "; starting with an empty client cache";
        return;
    }

    if (!doc.is_object()) {
        Log::warn() << "ClientCache: " << path_ << " is not a JSON object; "
                    << "starting with an empty client cache";
        return;
    }

    for (auto it = doc.begin(); it != doc.end(); ++it) {
        if (!it.value().is_array()) {
            Log::warn() << "ClientCache: skipping non-array client list for "
                        << "network \"" << it.key() << "\" in " << path_;
            continue;
        }
        std::map<std::string, ClientInfo> network_clients;
        for (const auto& entry : it.value()) {
            if (!entry.is_object()) {
                Log::warn() << "ClientCache: skipping non-object entry in "
                            << path_;
                continue;
            }
            try {
                const ClientInfo info = client_info_from_json(entry);
                if (info.id.empty()) {
                    Log::warn() << "ClientCache: skipping entry with empty id "
                                << "in " << path_;
                    continue;
                }
                network_clients[info.id] = std::move(info);
            } catch (const std::exception& e) {
                Log::warn() << "ClientCache: skipping invalid entry in "
                            << path_ << ": " << e.what();
                continue;
            }
        }
        clients_[it.key()] = std::move(network_clients);
    }
}

std::optional<ClientInfo>
ClientCache::client_info(const std::string& network,
                          const std::string& id) const
{
    const auto net_it = clients_.find(network);
    if (net_it == clients_.end())
        return std::nullopt;
    const auto id_it = net_it->second.find(id);
    if (id_it == net_it->second.end())
        return std::nullopt;
    return id_it->second;
}

bool
ClientCache::has(const std::string& network, const std::string& id) const
{
    const auto net_it = clients_.find(network);
    if (net_it == clients_.end())
        return false;
    return net_it->second.count(id) != 0;
}

bool
ClientCache::add(const std::string& network, const ClientInfo& info)
{
    // TOFU invariant: never overwrite an existing entry.
    if (has(network, info.id))
        return false;
    if (info.id.empty())
        return false;
    clients_[network][info.id] = info;
    save();
    return true;
}

void
ClientCache::update_last_seen(const std::string& network,
                               const std::string& id,
                               const std::string& address,
                               int64_t ts)
{
    const auto net_it = clients_.find(network);
    if (net_it == clients_.end()) {
        Log::warn() << "ClientCache: update_last_seen for unknown network \""
                    << network << "\"";
        return;
    }
    const auto id_it = net_it->second.find(id);
    if (id_it == net_it->second.end()) {
        Log::warn() << "ClientCache: update_last_seen for unknown client \""
                    << id << "\" in network \"" << network << "\"";
        return;
    }
    id_it->second.lastAddress = address;
    id_it->second.lastMessage = ts;
    save();
}

void
ClientCache::update_last_message(const std::string& network,
                                  const std::string& id,
                                  int64_t ts)
{
    const auto net_it = clients_.find(network);
    if (net_it == clients_.end()) {
        Log::warn() << "ClientCache: update_last_message for unknown network \""
                    << network << "\"";
        return;
    }
    const auto id_it = net_it->second.find(id);
    if (id_it == net_it->second.end()) {
        Log::warn() << "ClientCache: update_last_message for unknown client \""
                    << id << "\" in network \"" << network << "\"";
        return;
    }
    id_it->second.lastMessage = ts;
    save();
}

bool
ClientCache::remove(const std::string& network, const std::string& id)
{
    const auto net_it = clients_.find(network);
    if (net_it == clients_.end())
        return false;
    if (net_it->second.erase(id) == 0)
        return false;
    if (net_it->second.empty())
        clients_.erase(net_it);
    save();
    return true;
}

std::size_t
ClientCache::size() const
{
    std::size_t total = 0;
    for (const auto& entry : clients_)
        total += entry.second.size();
    return total;
}

void
ClientCache::save() const
{
    nlohmann::json doc = nlohmann::json::object();
    for (const auto& net_entry : clients_) {
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& id_entry : net_entry.second)
            arr.push_back(client_info_to_json(id_entry.second));
        doc[net_entry.first] = std::move(arr);
    }
    Log::debug() << "ClientCache: saving " << size() << " clients to "
                 << path_;
    try {
        dqvn::Platform::instance().write_file_atomic(path_, doc.dump(2) + "\n");
    } catch (const std::exception& e) {
        // The cache is derived state: failing to persist it must not take down
        // the node or client, so the in-memory state stays authoritative and a
        // later save() may well succeed.  update_last_message() runs on every
        // message from a client connection, so the failure is logged once
        // rather than once per call, which would otherwise flood the log.
        if (!save_failed_) {
            save_failed_ = true;
            Log::warn() << "ClientCache: cannot write " << path_ << ": "
                        << e.what()
                        << "; keeping the client cache in memory only";
        }
        return;
    }
    if (save_failed_) {
        save_failed_ = false;
        Log::info() << "ClientCache: writing " << path_ << " again";
    }
}

ClientInfo&
ClientCache::client_info_ref(const std::string& network,
                              const std::string& id)
{
    // Caller must have verified existence beforehand.  Still handles
    // the missing-network case gracefully for robustness.
    return clients_[network][id];
}

} // namespace dqvn
