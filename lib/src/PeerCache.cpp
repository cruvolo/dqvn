// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "PeerCache.h"

#include "Log.h"
#include "Platform.h"
#include "PublicIpAddress.h"
#include "Util.h"

#include <boost/system/error_code.hpp>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <ctime>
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

// Deserialize the full peer entry including optional connectivity and identity
// fields.  Absent fields default to zero/empty for backward compatibility with
// old-format cache files.
std::pair<Peer, PeerInfo>
peer_entry_from_json(const nlohmann::json& j)
{
    Peer peer = peer_from_json(j);
    PeerInfo info;
    if (j.contains("lastAttempt") && !j["lastAttempt"].is_null())
        info.lastAttempt = j["lastAttempt"].get<int64_t>();
    if (j.contains("lastConnect") && !j["lastConnect"].is_null())
        info.lastConnect = j["lastConnect"].get<int64_t>();
    if (j.contains("connectAttemptCount") && !j["connectAttemptCount"].is_null())
        info.connectAttemptCount = j["connectAttemptCount"].get<int>();
    if (j.contains("connectSuccessCount") && !j["connectSuccessCount"].is_null())
        info.connectSuccessCount = j["connectSuccessCount"].get<int>();
    if (j.contains("id") && !j["id"].is_null())
        info.id = j["id"].get<std::string>();
    if (j.contains("pubkey") && !j["pubkey"].is_null())
        info.pubkey = j["pubkey"].get<std::string>();
    if (j.contains("comment") && !j["comment"].is_null())
        info.comment = j["comment"].get<std::string>();
    return {peer, info};
}

nlohmann::json
peer_to_json(const Peer& peer)
{
    nlohmann::json j;
    j["address"] = peer.address.to_string();
    j["port"] = peer.port;
    return j;
}

// Serialize a peer entry including all non-default PeerInfo fields.  Fields
// are omitted when they hold their default value so the on-disk format stays
// compact and old-format files remain backward compatible.
nlohmann::json
peer_entry_to_json(const Peer& peer, const PeerInfo& info)
{
    nlohmann::json j = peer_to_json(peer);
    // Connectivity counters are always serialized -- even as null -- so the
    // on-disk format is self-describing: every field is present for each peer,
    // and old-format files (missing these keys) load with defaults.
    j["lastAttempt"] = info.lastAttempt != 0 ? nlohmann::json(info.lastAttempt) : nullptr;
    j["lastConnect"] = info.lastConnect != 0 ? nlohmann::json(info.lastConnect) : nullptr;
    j["connectAttemptCount"] = info.connectAttemptCount != 0 ? nlohmann::json(info.connectAttemptCount) : nullptr;
    j["connectSuccessCount"] = info.connectSuccessCount != 0 ? nlohmann::json(info.connectSuccessCount) : nullptr;
    // Identity fields are always serialized -- even as null -- so the on-disk
    // format is self-describing: a reader sees "id": null for a peer whose
    // identity hasn't been learned yet, distinct from an old-format file where
    // the key is absent entirely.
    j["id"] = info.id.empty() ? nullptr : nlohmann::json(info.id);
    j["pubkey"] = info.pubkey.empty() ? nullptr : nlohmann::json(info.pubkey);
    j["comment"] = info.comment.empty() ? nullptr : nlohmann::json(info.comment);
    return j;
}

// The normalized form of an address for comparison: a v4-mapped IPv6 address
// ("::ffff:127.0.0.1") rewritten as the equivalent IPv4 address, so the two
// spellings of the same host compare equal.
boost::asio::ip::address
normalize_address(boost::asio::ip::address address)
{
    if (address.is_v6() && address.to_v6().is_v4_mapped())
        return address.to_v6().to_v4();
    return address;
}

// Return a copy of `peer` with a v4-mapped IPv6 address rewritten as the
// equivalent IPv4 address, so the two spellings of the same peer deduplicate
// to one set entry.
Peer
normalize(Peer peer)
{
    peer.address = normalize_address(peer.address);
    return peer;
}

} // namespace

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
        std::map<Peer, PeerInfo> network_peers;
        for (const auto& entry : it.value()) {
            try {
                const auto parsed = peer_entry_from_json(entry);
                network_peers.insert({normalize(parsed.first), parsed.second});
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
    std::set<Peer> result;
    for (const auto& entry : it->second)
        result.insert(entry.first);
    return result;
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
    const auto result = peers_[network].insert({normalize(peer), PeerInfo{}});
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
        for (const auto& peer_entry : entry.second)
            arr.push_back(peer_entry_to_json(peer_entry.first, peer_entry.second));
        doc[entry.first] = std::move(arr);
    }
    Log::debug() << "PeerCache: saving " << size() << " peers to " << path_;
    write_file(path_, doc.dump(2) + "\n");
}

std::map<Peer, PeerInfo>
PeerCache::peers_with_info(const std::string& network) const
{
    const auto it = peers_.find(network);
    if (it == peers_.end())
        return {};
    // Return a copy so callers see the current state atomically.
    return it->second;
}

std::optional<PeerInfo>
PeerCache::peer_info(const std::string& network, const Peer& peer) const
{
    const auto net_it = peers_.find(network);
    if (net_it == peers_.end())
        return std::nullopt;
    const auto peer_it = net_it->second.find(normalize(peer));
    if (peer_it == net_it->second.end())
        return std::nullopt;
    return peer_it->second;
}

void
PeerCache::record_attempt(const std::string& network, const Peer& peer)
{
    const Peer key = normalize(peer);
    auto& inner = peers_[network];
    auto it = inner.find(key);
    if (it == inner.end()) {
        it = inner.insert({key, PeerInfo{}}).first;
    }
    PeerInfo& info = it->second;
    info.lastAttempt = static_cast<int64_t>(std::time(nullptr));
    ++info.connectAttemptCount;
    save();
}

void
PeerCache::record_connect(const std::string& network, const Peer& peer)
{
    const Peer key = normalize(peer);
    auto& inner = peers_[network];
    auto it = inner.find(key);
    if (it == inner.end()) {
        it = inner.insert({key, PeerInfo{}}).first;
    }
    PeerInfo& info = it->second;
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    info.lastAttempt = now;
    info.lastConnect = now;
    ++info.connectSuccessCount;
    save();
}

void
PeerCache::set_peer_id(const std::string& network, const Peer& peer,
                       const std::string& id)
{
    const Peer key = normalize(peer);
    auto& inner = peers_[network];
    auto it = inner.find(key);
    if (it == inner.end())
        it = inner.insert({key, PeerInfo{}}).first;
    it->second.id = id;
    save();
}

void
PeerCache::set_peer_pubkey(const std::string& network, const Peer& peer,
                           const std::string& pubkey)
{
    const Peer key = normalize(peer);
    auto& inner = peers_[network];
    auto it = inner.find(key);
    if (it == inner.end())
        it = inner.insert({key, PeerInfo{}}).first;
    it->second.pubkey = pubkey;
    save();
}

void
PeerCache::set_peer_comment(const std::string& network, const Peer& peer,
                            const std::string& comment)
{
    const Peer key = normalize(peer);
    auto& inner = peers_[network];
    auto it = inner.find(key);
    if (it == inner.end())
        it = inner.insert({key, PeerInfo{}}).first;
    it->second.comment = comment;
    save();
}

std::size_t
add_irc_peers(PeerCache& cache, const std::string& network,
              const std::vector<std::string>& nicks, bool ignore_self,
              const std::vector<Peer>& self_identities,
              const std::string& node_prefix)
{
    // The host's own advertised identities, for the self-exclusion: the node's
    // advertiseAddr pairs, or its public addresses each paired with its
    // listening port.  A discovered peer is "self" only when both its address
    // and port match one of these, so a node never caches itself, but a
    // different node sharing an address (or the same address on another port)
    // is still a peer.  normalize() applies the same v4-mapped rewrite the
    // decoded peers are matched against.
    std::set<Peer> self;
    if (ignore_self) {
        for (const Peer& identity : self_identities)
            self.insert(normalize(identity));
    }

    std::size_t added = 0;
    for (const std::string& nick : nicks) {
        // Ignore nicks that do not carry the discovery prefix; the channel
        // holds ordinary users too.
        if (node_prefix.empty() || nick.size() < node_prefix.size() ||
            nick.compare(0, node_prefix.size(), node_prefix) != 0)
            continue;

        Peer peer;
        try {
            peer = irc_peer_from_nick(nick, node_prefix);
        } catch (const std::invalid_argument& e) {
            Log::warn() << "peer discovery: ignoring malformed nick \"" << nick
                        << "\": " << e.what();
            continue;
        }

        // A node's own discovery nick is on the channel too; never cache its
        // identity (the node would just be recording itself).
        if (ignore_self && self.count(normalize(peer)) != 0) {
            Log::debug() << "peer discovery: skipping own identity "
                         << format_address_port(peer.address.to_string(), peer.port);
            continue;
        }

        if (cache.add(network, peer))
            ++added;
        Log::info() << "peer discovered: " << format_address_port(peer.address.to_string(), peer.port)
                    << " (nick " << nick << ")";
    }
    return added;
}

std::size_t
add_dns_peers(PeerCache& cache, const std::string& network,
              const std::string& hostname, uint16_t port)
{
    // Resolution is best-effort: the configured seed names may not exist yet
    // (the infrastructure is being stood up), the resolver may be
    // unreachable, or the host may be temporarily down.  Warn and leave the
    // cache untouched so a lookup failure cannot stop the node or client from
    // starting; every kept peer is logged, so the operator sees what was
    // seeded and what was skipped.
    std::vector<boost::asio::ip::address> addresses;
    try {
        addresses = Platform::instance().resolve_dns(hostname);
    } catch (const std::exception& e) {
        Log::warn() << "peer discovery dns: cannot resolve \"" << hostname
                    << "\": " << e.what();
        return 0;
    }

    std::size_t added = 0;
    for (const boost::asio::ip::address& address : addresses) {
        if (cache.add(network, Peer{address, port}))
            ++added;
        Log::info() << "peer discovered: " << format_address_port(address.to_string(), port)
                    << " (dns " << hostname << ")";
    }
    return added;
}

std::size_t
add_fallback_seeds(PeerCache& cache, const std::string& network,
                   const std::vector<std::string>& seeds)
{
    // Seeding from static fallbackSeeds is fully local: parse_advertise_addr
    // never touches the network and returns nullopt for anything malformed,
    // which is skipped with a warning so a bad entry cannot stop the node or
    // client from starting.  Every kept peer is logged, so the operator sees
    // what was seeded and what was skipped.
    std::size_t added = 0;
    for (const std::string& seed : seeds) {
        const std::optional<Peer> peer = parse_advertise_addr(seed);
        if (!peer) {
            Log::warn() << "peer discovery fallback: skipping malformed seed \""
                        << seed << "\"";
            continue;
        }
        if (cache.add(network, *peer))
            ++added;
        Log::info() << "peer discovered: " << format_address_port(peer->address.to_string(), peer->port)
                    << " (fallback seed)";
    }
    return added;
}

} // namespace dqvn
