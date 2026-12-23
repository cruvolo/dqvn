// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "ClientCache.h"

#include "KeyCache.h"
#include "Log.h"
#include "Platform.h"
#include "Util.h"
#include "crypto/KeyPair.h"

#include <boost/system/error_code.hpp>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <memory>
#include <stdexcept>
#include <ctime>
#include <utility>

using dqvn::Log;

namespace dqvn
{

namespace
{

std::string
fingerprint_of_public_key(const std::string& pem)
{
    if (pem.empty())
        return std::string();
    try {
        const std::unique_ptr<crypto::KeyPair> key =
            crypto::KeyPair::load_public_key_pem(pem);
        return key ? key->fingerprint_wire() : std::string();
    } catch (const std::exception&) {
        return std::string();
    }
}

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

ClientCache::ClientCache(const std::string& path, int save_interval_seconds)
    : path_(path)
    , save_interval_seconds_(save_interval_seconds > 0 ? save_interval_seconds : 0)
{
    load();
}

ClientCache::~ClientCache()
{
    // A coalesced change may still be pending; a clean shutdown must not lose
    // it.  request_save() would honour the interval again, so write directly.
    // The line is logged before that write, so a run whose changes never
    // reached disk is diagnosable: a shutdown that does not reach this
    // destructor at all (a hard kill) leaves a log ending at the deferred
    // write below, with no flush after it.
    if (dirty_) {
        Log::info() << "ClientCache: flushing " << size() << " clients to " << path_
                    << " at shutdown (a coalesced write was still pending)";
        save();
    }
}

void
ClientCache::request_save() const
{
    // With no interval, and otherwise once the interval has elapsed, the write
    // happens now.  In between, the change only marks the cache dirty: the next
    // change past the interval, an explicit save(), or the destructor writes
    // one file covering every change in the burst.
    const int64_t now = dqvn::now();
    if (save_interval_seconds_ <= 0 || next_save_at_ <= 0 || now >= next_save_at_) {
        save();
        return;
    }
    // Log the first deferred change of a window, and only that one: it is the
    // point where the file on disk starts lagging the cache in memory, so a run
    // that ends before the next write (a hard kill, the only stop Windows
    // offers today) is diagnosable from the log.  The rest of the burst would
    // only repeat the line.
    if (!dirty_) {
        dirty_ = true;
        Log::info() << "ClientCache: " << size() << " clients changed; write to " << path_
                    << " deferred for up to " << (next_save_at_ - now)
                    << "s (the save interval is " << save_interval_seconds_ << "s)";
    }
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

std::optional<ClientInfo>
ClientCache::client_by_fingerprint(const std::string& network,
                                   const std::string& fingerprint) const
{
    if (fingerprint.empty())
        return std::nullopt;
    for (const auto& entry : clients(network)) {
        if (entry.first.empty() || entry.second.pubkey.empty())
            continue;
        if (fingerprint_of_public_key(entry.second.pubkey) == fingerprint) {
            Log::debug() << "ClientCache: client " << entry.first
                         << " found by fingerprint " << fingerprint;
            return entry.second;
        }
    }
    Log::debug() << "ClientCache: no client found by fingerprint "
                 << fingerprint;
    return std::nullopt;
}

std::map<std::string, ClientInfo>
ClientCache::clients(const std::string& network) const
{
    const auto net_it = clients_.find(network);
    if (net_it == clients_.end())
        return {};
    return net_it->second;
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
    // The cache has just pinned this key under TOFU, so the parsed copy may be
    // filed for reuse.  A malformed PEM is ignored; it is the caller's to
    // report, and the persisted cache keeps the text as opaque.
    KeyCache::instance().add_if_valid(info.id, info.pubkey);
    request_save();
    if (!info.pubkey.empty())
        notify_key_added(info.id, info.pubkey);
    return true;
}

bool
ClientCache::set_pubkey(const std::string& network,
                        const std::string& id,
                        const std::string& pubkey)
{
    if (id.empty() || pubkey.empty())
        return false;
    const auto net_it = clients_.find(network);
    if (net_it == clients_.end())
        return false;
    const auto id_it = net_it->second.find(id);
    if (id_it == net_it->second.end())
        return false;
    // TOFU invariant: an existing key is never replaced.
    if (!id_it->second.pubkey.empty())
        return false;
    id_it->second.pubkey = pubkey;
    KeyCache::instance().add_if_valid(id, pubkey);
    request_save();
    notify_key_added(id, pubkey);
    return true;
}

bool
ClientCache::clear_pubkey(const std::string& network, const std::string& id)
{
    if (id.empty())
        return false;
    const auto net_it = clients_.find(network);
    if (net_it == clients_.end())
        return false;
    const auto id_it = net_it->second.find(id);
    if (id_it == net_it->second.end() || id_it->second.pubkey.empty()) {
        Log::debug() << "ClientCache: clear_pubkey: no key for " << id;
        return false;
    }
    id_it->second.pubkey.clear();
    KeyCache::instance().erase(id);
    request_save();
    Log::info() << "ClientCache: cleared the public key for " << id;
    return true;
}

void
ClientCache::set_key_added_callback(KeyAddedCallback cb)
{
    key_added_callback_ = std::move(cb);
}

void
ClientCache::notify_key_added(const std::string& id, const std::string& pubkey)
{
    if (!key_added_callback_ || pubkey.empty())
        return;
    const std::string fingerprint = fingerprint_of_public_key(pubkey);
    if (fingerprint.empty())
        return;
    Log::debug() << "ClientCache: key added for \"" << id
                 << "\" fingerprint " << fingerprint;
    try {
        key_added_callback_(id, fingerprint);
    } catch (const std::exception& e) {
        Log::error() << "ClientCache: key-added callback for " << id
                     << " failed: " << e.what();
    } catch (...) {
        Log::error() << "ClientCache: key-added callback for " << id
                     << " failed with an unknown exception";
    }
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
    request_save();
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
    request_save();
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
    // The identity is forgotten, so its parsed key must not remain reachable.
    KeyCache::instance().erase(id);
    request_save();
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
    Log::info() << "ClientCache: saving " << size() << " clients to " << path_
                << (dirty_ ? " (covering coalesced changes)" : "");
    // Retries are spaced like new changes, so an unwritable directory is not
    // pounded once per mutation; only a successful write clears the pending
    // flag.
    next_save_at_ = dqvn::now() + save_interval_seconds_;
    try {
        dqvn::Platform::instance().write_file_atomic(path_, doc.dump(2) + "\n");
    } catch (const std::exception& e) {
        // The cache is derived state: failing to persist it must not take down
        // the node or client.  The in-memory state stays authoritative and the
        // change stays pending, so a later save() retries it rather than
        // dropping it.  update_last_message() runs on every message from a
        // client connection, so the failure is logged once rather than once per
        // call, which would otherwise flood the log.        dirty_ = true;
        if (!save_failed_) {
            save_failed_ = true;
            Log::warn() << "ClientCache: cannot write " << path_ << ": "
                        << e.what()
                        << "; keeping the client cache in memory only";
        }
        return;
    }
    dirty_ = false;
    if (save_failed_) {
        save_failed_ = false;
        Log::info() << "ClientCache: writing " << path_ << " again";
    }
}

} // namespace dqvn
