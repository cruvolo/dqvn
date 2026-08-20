// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "PeerCache.h"

#include "Log.h"
#include "Platform.h"

#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <utility>

using dqvn::Log;

namespace dqvn
{

namespace
{

// Write `text` to `path`, creating the parent directory as needed.  Throws
// std::runtime_error on failure.  Mirrors the write_file helper in Config.cpp.
void
write_file(const std::string& path, const std::string& text)
{
    const std::filesystem::path fs_path(path);
    const std::filesystem::path parent = fs_path.parent_path();
    if (!parent.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(parent, ec);
        if (ec)
            throw std::runtime_error("PeerCache: cannot create cache directory: " + ec.message());
    }
    std::ofstream out(path, std::ios::binary);
    if (!out)
        throw std::runtime_error("PeerCache: cannot open " + path + " for writing");
    out << text;
    if (!out)
        throw std::runtime_error("PeerCache: failed to write " + path);
}

// Read the entire file into a string.  Throws std::runtime_error on failure.
std::string
read_file(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw std::runtime_error("PeerCache: cannot open " + path + " for reading");
    std::ostringstream contents;
    contents << in.rdbuf();
    if (in.bad())
        throw std::runtime_error("PeerCache: failed to read " + path);
    return contents.str();
}

// One JSON peer entry to a dqvn::Peer.  Throws nlohmann::json::exception
// (missing key, wrong type) or boost::system::system_error (unparseable
// address) on invalid input; callers catch and skip the entry.
Peer
peer_from_json(const nlohmann::json& j)
{
    Peer peer;
    peer.address =
        boost::asio::ip::make_address(j.at("address").get<std::string>());
    const int port = j.at("port").get<int>();
    if (port < 1 || port > 65535)
        throw std::invalid_argument("PeerCache: port out of range: " + std::to_string(port));
    peer.port = static_cast<uint16_t>(port);
    return peer;
}

nlohmann::json
peer_to_json(const Peer& peer)
{
    nlohmann::json j;
    j["address"] = peer.address.to_string();
    j["port"] = peer.port;
    return j;
}

// Return a copy of `peer` with a v4-mapped IPv6 address ("::ffff:127.0.0.1")
// rewritten as the equivalent IPv4 address, so the two spellings of the same
// peer deduplicate to one set entry.
Peer
normalize(Peer peer)
{
    if (peer.address.is_v6() && peer.address.to_v6().is_v4_mapped())
        peer.address = peer.address.to_v6().to_v4();
    return peer;
}

} // namespace

bool
operator==(const Peer& a, const Peer& b)
{
    return a.address == b.address && a.port == b.port;
}

bool
operator!=(const Peer& a, const Peer& b)
{
    return !(a == b);
}

bool
operator<(const Peer& a, const Peer& b)
{
    if (a.address != b.address)
        return a.address < b.address;
    return a.port < b.port;
}

std::string
PeerCache::cache_path()
{
    return (std::filesystem::path(dqvn::Platform::instance().config_directory()) /
            "peer-cache.json").string();
}

PeerCache::PeerCache(const std::string& path)
    : path_(path)
{
    load();
}

void
PeerCache::load()
{
    std::error_code ec;
    const bool exists = std::filesystem::exists(path_, ec);
    if (ec) {
        Log::warn() << "PeerCache: cannot check " << path_ << ": " << ec.message()
                    << "; starting with an empty peer cache";
        return;
    }
    if (!exists)
        return;  // first run: no cache file yet, nothing to load

    nlohmann::json doc;
    try {
        doc = nlohmann::json::parse(read_file(path_));
    } catch (const std::exception& e) {
        Log::warn() << "PeerCache: cannot parse " << path_ << ": " << e.what()
                    << "; starting with an empty peer cache";
        return;
    }

    if (!doc.is_object()) {
        Log::warn() << "PeerCache: " << path_ << " is not a JSON object; "
                    << "starting with an empty peer cache";
        return;
    }

    for (auto it = doc.begin(); it != doc.end(); ++it) {
        if (!it.value().is_array()) {
            Log::warn() << "PeerCache: skipping non-array peer list for network \""
                        << it.key() << "\" in " << path_;
            continue;
        }
        std::set<Peer> network_peers;
        for (const auto& entry : it.value()) {
            try {
                network_peers.insert(normalize(peer_from_json(entry)));
            } catch (const std::exception& e) {
                Log::warn() << "PeerCache: skipping invalid peer in " << path_
                            << ": " << e.what();
            }
        }
        peers_[it.key()] = std::move(network_peers);
    }
}

std::set<Peer>
PeerCache::peers(const std::string& network) const
{
    const auto it = peers_.find(network);
    if (it == peers_.end())
        return {};
    return it->second;
}

bool
PeerCache::contains(const std::string& network, const Peer& peer) const
{
    const auto it = peers_.find(network);
    if (it == peers_.end())
        return false;
    return it->second.count(normalize(peer)) != 0;
}

std::size_t
PeerCache::size() const
{
    std::size_t total = 0;
    for (const auto& entry : peers_)
        total += entry.second.size();
    return total;
}

bool
PeerCache::add(const std::string& network, const Peer& peer)
{
    const auto result = peers_[network].insert(normalize(peer));
    if (!result.second)
        return false;  // already cached: no state change, no write
    save();
    return true;
}

bool
PeerCache::add(const std::string& network, const std::string& address,
               uint16_t port)
{
    std::string text = address;
    // Accept a bracketed IPv6 literal, e.g. "[::1]".
    if (text.size() >= 2 && text.front() == '[' && text.back() == ']')
        text = text.substr(1, text.size() - 2);
    try {
        return add(network, Peer{boost::asio::ip::make_address(text), port});
    } catch (const std::exception& e) {
        throw std::invalid_argument("PeerCache: unparseable address \"" +
                                    address + "\": " + e.what());
    }
}

bool
PeerCache::remove(const std::string& network, const Peer& peer)
{
    const auto it = peers_.find(network);
    if (it == peers_.end())
        return false;
    if (it->second.erase(normalize(peer)) == 0)
        return false;
    if (it->second.empty())
        peers_.erase(it);
    save();
    return true;
}

void
PeerCache::save() const
{
    nlohmann::json doc = nlohmann::json::object();
    for (const auto& entry : peers_) {
        nlohmann::json arr = nlohmann::json::array();
        for (const Peer& peer : entry.second)
            arr.push_back(peer_to_json(peer));
        doc[entry.first] = std::move(arr);
    }
    Log::debug() << "PeerCache: saving " << size() << " peers to " << path_;
    write_file(path_, doc.dump(2) + "\n");
}

} // namespace dqvn
