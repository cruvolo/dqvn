// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "PeerCache.h"

#include "JsonParse.h"
#include "KeyCache.h"
#include "Log.h"
#include "Platform.h"
#include "PublicIpAddress.h"
#include "Util.h"
#include "crypto/KeyPair.h"

#include <boost/system/error_code.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <ctime>
#include <utility>

using dqvn::Log;

namespace dqvn
{

// Backoff constants for retry_backoff_seconds(): the first retry waits one base
// interval and each further consecutive failure doubles it, up to a fixed
// ceiling.  The shift is capped separately so the multiplication cannot
// overflow before the ceiling clamps it.
namespace
{
constexpr int64_t kRetryBackoffBaseSeconds = 30;
constexpr int64_t kRetryBackoffMaxSeconds = 3600;
constexpr int kRetryBackoffMaxShift = 10;

// The wire fingerprint of a public-key PEM, or "" when it cannot be parsed.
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
}

int64_t
retry_backoff_seconds(int attempt_count)
{
    if (attempt_count <= 0)
        return 0;
    const int shift = std::min(attempt_count - 1, kRetryBackoffMaxShift);
    const int64_t delay = kRetryBackoffBaseSeconds << shift;
    return std::min(delay, kRetryBackoffMaxSeconds);
}

namespace
{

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
// fields.  Absent fields default to zero/empty.
std::pair<Peer, PeerInfo>
peer_entry_from_json(const nlohmann::json& j)
{
    Peer peer = peer_from_json(j);
    PeerInfo info;
    if (j.contains("lastAttempt") && !j["lastAttempt"].is_null())
        info.lastAttempt = j["lastAttempt"].get<int64_t>();
    if (j.contains("lastConnect") && !j["lastConnect"].is_null())
        info.lastConnect = j["lastConnect"].get<int64_t>();
    if (j.contains("nextRetryAt") && !j["nextRetryAt"].is_null())
        info.nextRetryAt = j["nextRetryAt"].get<int64_t>();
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
    if (j.contains("userAgent") && !j["userAgent"].is_null())
        info.userAgent = j["userAgent"].get<std::string>();
    if (j.contains("self") && !j["self"].is_null())
        info.self = j["self"].get<bool>();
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
// compact.
nlohmann::json
peer_entry_to_json(const Peer& peer, const PeerInfo& info)
{
    nlohmann::json j = peer_to_json(peer);
    // Connectivity timestamps are null when never-attempted; count fields
    // default to 0 rather than null so consumers always see an integer.
    j["lastAttempt"] = info.lastAttempt != 0 ? nlohmann::json(info.lastAttempt) : nullptr;
    j["lastConnect"] = info.lastConnect != 0 ? nlohmann::json(info.lastConnect) : nullptr;
    j["nextRetryAt"] = info.nextRetryAt != 0 ? nlohmann::json(info.nextRetryAt) : nullptr;
    j["connectAttemptCount"] = info.connectAttemptCount;
    j["connectSuccessCount"] = info.connectSuccessCount;
    // Identity fields are always serialized -- even as null -- so the on-disk
    // format is self-describing: a reader sees "id": null for a peer whose
    // identity hasn't been learned yet, distinct from an old-format file where
    // the key is absent entirely.
    j["id"] = info.id.empty() ? nullptr : nlohmann::json(info.id);
    j["pubkey"] = info.pubkey.empty() ? nullptr : nlohmann::json(info.pubkey);
    j["comment"] = info.comment.empty() ? nullptr : nlohmann::json(info.comment);
    j["userAgent"] = info.userAgent.empty() ? nullptr : nlohmann::json(info.userAgent);
    // Written only when true, so the common (non-self) case stays compact and
    // old-format files keep loading.
    if (info.self)
        j["self"] = true;
    return j;
}

// Deserialize an identity-only entry (no address/port).  The entry must
// carry a non-null "id".  Absent fields default to zero/empty.  Throws
// std::invalid_argument when "id" is missing or null.
PeerInfo
identity_entry_from_json(const nlohmann::json& j)
{
    if (!j.contains("id") || j["id"].is_null())
        throw std::invalid_argument("PeerCache: identity entry missing \"id\"");
    PeerInfo info;
    info.id = j["id"].get<std::string>();
    if (j.contains("pubkey") && !j["pubkey"].is_null())
        info.pubkey = j["pubkey"].get<std::string>();
    if (j.contains("comment") && !j["comment"].is_null())
        info.comment = j["comment"].get<std::string>();
    if (j.contains("userAgent") && !j["userAgent"].is_null())
        info.userAgent = j["userAgent"].get<std::string>();
    if (j.contains("lastAttempt") && !j["lastAttempt"].is_null())
        info.lastAttempt = j["lastAttempt"].get<int64_t>();
    if (j.contains("lastConnect") && !j["lastConnect"].is_null())
        info.lastConnect = j["lastConnect"].get<int64_t>();
    if (j.contains("nextRetryAt") && !j["nextRetryAt"].is_null())
        info.nextRetryAt = j["nextRetryAt"].get<int64_t>();
    if (j.contains("connectAttemptCount") && !j["connectAttemptCount"].is_null())
        info.connectAttemptCount = j["connectAttemptCount"].get<int>();
    if (j.contains("connectSuccessCount") && !j["connectSuccessCount"].is_null())
        info.connectSuccessCount = j["connectSuccessCount"].get<int>();
    if (j.contains("self") && !j["self"].is_null())
        info.self = j["self"].get<bool>();
    return info;
}

// Serialize an identity-only entry.  address and port are always null; the
// info fields use the same null-when-empty convention as peer_entry_to_json.
nlohmann::json
identity_entry_to_json(const PeerInfo& info)
{
    nlohmann::json j = nlohmann::json::object();
    j["address"] = nullptr;
    j["port"] = nullptr;
    j["id"] = info.id.empty() ? nullptr : nlohmann::json(info.id);
    j["pubkey"] = info.pubkey.empty() ? nullptr : nlohmann::json(info.pubkey);
    j["comment"] = info.comment.empty() ? nullptr : nlohmann::json(info.comment);
    j["userAgent"] = info.userAgent.empty() ? nullptr : nlohmann::json(info.userAgent);
    j["lastAttempt"] = info.lastAttempt != 0 ? nlohmann::json(info.lastAttempt) : nullptr;
    j["lastConnect"] = info.lastConnect != 0 ? nlohmann::json(info.lastConnect) : nullptr;
    j["nextRetryAt"] = info.nextRetryAt != 0 ? nlohmann::json(info.nextRetryAt) : nullptr;
    j["connectAttemptCount"] = info.connectAttemptCount;
    j["connectSuccessCount"] = info.connectSuccessCount;
    if (info.self)
        j["self"] = true;
    return j;
}

// The normalized form of an address for comparison: a v4-mapped IPv6 address
// ("::ffff:127.0.0.1") rewritten as the equivalent IPv4 address, so the two
// spellings of the same host compare equal.
boost::asio::ip::address
normalize_address(boost::asio::ip::address address)
{
    if (address.is_v6() && address.to_v6().is_v4_mapped())
        return boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, address.to_v6());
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

// Normalize a self-identity list into a set for O(1) lookup, so a seed whose
// (address, port) matches one of the host's own advertised identities is
// skipped.  Empty when the caller passes no identities.
std::set<Peer>
self_identity_set(const std::vector<Peer>& self_identities)
{
    std::set<Peer> self;
    for (const Peer& identity : self_identities)
        self.insert(normalize(identity));
    return self;
}

} // namespace

std::string
PeerCache::cache_path()
{
    return (std::filesystem::path(dqvn::Platform::instance().config_directory()) /
            "peer-cache.json").string();
}

PeerCache::PeerCache(const std::string& path, int save_interval_seconds)
    : path_(path)
    , save_interval_seconds_(save_interval_seconds > 0 ? save_interval_seconds : 0)
{
    load();
}

PeerCache::~PeerCache()
{
    // A coalesced change may still be pending; a clean shutdown must not lose
    // it.  request_save() would honour the interval again, so write directly.
    // The line is logged before that write, so a run whose changes never
    // reached disk is diagnosable: a shutdown that does not reach this
    // destructor at all (a hard kill) leaves a log ending at the deferred
    // write below, with no flush after it.
    if (dirty_) {
        Log::info() << "PeerCache: flushing " << size() << " peers to " << path_
                    << " at shutdown (a coalesced write was still pending)";
        save();
    }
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
        doc = parse_json_bounded(dqvn::read_file(path_));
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
        std::map<std::string, PeerInfo> network_identities;
        std::map<std::string, std::set<Peer>> network_id_map;
        for (const auto& entry : it.value()) {
            if (!entry.is_object()) {
                Log::warn() << "PeerCache: skipping non-object entry in " << path_;
                continue;
            }
            // An entry with a non-null "address" is an address-keyed peer;
            // one with a non-null "id" and no address is an identity record.
            // Old-format files (address+port only) still hit the peer path
            // because they always have address/port.
            if (entry.contains("address") && !entry["address"].is_null()) {
                try {
                    const auto parsed = peer_entry_from_json(entry);
                    const Peer key = normalize(parsed.first);
                    network_peers.insert({key, parsed.second});
                    // If this address-keyed entry also carries an id, index it.
                    // An id can be carried by several addresses -- entry per
                    // listening address of one node, as save() writes them --
                    // so each entry is added to the id's set rather than
                    // replacing the one before it.
                    if (!parsed.second.id.empty())
                        network_id_map[parsed.second.id].insert(key);
                    continue;
                } catch (const std::exception& e) {
                    Log::warn() << "PeerCache: skipping invalid peer in " << path_
                                << ": " << e.what();
                    continue;
                }
            }
            // No address: try identity entry.
            if (entry.contains("id") && !entry["id"].is_null()) {
                try {
                    const auto info = identity_entry_from_json(entry);
                    network_identities.insert({info.id, info});
                } catch (const std::exception& e) {
                    Log::warn() << "PeerCache: skipping invalid identity entry in "
                                << path_ << ": " << e.what();
                }
                continue;
            }
            // Entry has neither an address nor an id: skip.
            Log::warn() << "PeerCache: skipping entry with neither address nor id in "
                        << path_;
        }
        peers_[it.key()] = std::move(network_peers);
        identities_[it.key()] = std::move(network_identities);
        if (!network_id_map.empty())
            id_to_peer_[it.key()] = std::move(network_id_map);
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
    for (const auto& entry : identities_)
        total += entry.second.size();
    return total;
}

bool
PeerCache::add(const std::string& network, const Peer& peer)
{
    const auto result = peers_[network].insert({normalize(peer), PeerInfo{}});
    if (!result.second)
        return false;  // already cached: no state change, no write
    request_save();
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

    // Only address parsing is reported as an unparseable address.  The try
    // deliberately stops before add(): a failure to persist the cache is not a
    // bad address, and save() reports it itself.
    boost::asio::ip::address parsed;
    try {
        parsed = boost::asio::ip::make_address(text);
    } catch (const std::exception& e) {
        throw std::invalid_argument("PeerCache: unparseable address \"" +
                                    address + "\": " + e.what());
    }
    return add(network, Peer{parsed, port});
}

bool
PeerCache::add_with_identity(const std::string& network,
                             const Peer& peer,
                             const std::string& id,
                             const std::string& pubkey,
                             const std::string& userAgent,
                             const std::string& comment)
{
    // A peer that was not cached yet is a change whatever else follows; one
    // that was already there changes only if a field is filled in below.
    bool changed = add(network, peer);

    // Read the entry back after add() so the fields below are judged from the
    // state the cache actually holds.
    const std::optional<PeerInfo> info = peer_info(network, peer);
    if (!info)
        return changed;

    const std::string where =
        format_address_port(peer.address.to_string(), peer.port);

    // The id is only ever filled in, never replaced, and a claim that
    // contradicts the identity the cache already holds is not applied at all:
    // the address is left unidentified rather than bound to an id (and a key)
    // of a node this peer has not proved itself to be.
    bool refused = false;
    if (!id.empty()) {
        if (info->id.empty()) {
            // A key already pinned for this id is the trusted copy: a claim
            // naming that id with a different key is one of two nodes that
            // cannot both be it.
            const std::optional<PeerInfo> known = identity_info(network, id);
            if (known && !known->pubkey.empty() && !pubkey.empty()
                && known->pubkey != pubkey) {
                Log::warn() << "peer cache: node " << id << " is already "
                            << "pinned to a different public key; ignoring "
                            << "the claim for " << where;
                // TODO: demote the trust in this peer: it claims an id the
                // cache binds to another key, so it must not be trusted as
                // that node, and the existing pin must not be treated as
                // verified until the conflict is resolved.  Trust scoring is
                // future work (proposal.md M8); until it lands the
                // conflicting claim is only refused and logged.
                refused = true;
            } else {
                set_peer_id(network, peer, id);
                changed = true;
            }
        } else if (info->id != id) {
            Log::warn() << "peer cache: " << where
                        << " is already identified as " << info->id
                        << "; ignoring a claim that it is " << id;
            // TODO: demote the trust in this peer: it claims an id that
            // contradicts the one already bound to its address.  Trust
            // scoring is future work (proposal.md M8); until it lands the
            // conflicting claim is only refused and logged.
            refused = true;
        }
    }

    if (!refused) {
        // The public key is pinned on first use (TOFU): it is stored when the
        // entry has none, and a later claim that disagrees is refused, never
        // substituted.
        if (info->pubkey.empty()) {
            if (!pubkey.empty()) {
                set_peer_pubkey(network, peer, pubkey);
                changed = true;
            }
        } else if (!pubkey.empty() && info->pubkey != pubkey) {
            Log::warn() << "peer cache: " << where
                        << " already has a public key; ignoring a claim that "
                        << "replaces it";
            // TODO: demote the trust in this peer: it presents a key that
            // contradicts the one pinned for the address.  Trust scoring is
            // future work (proposal.md M8); until it lands the conflicting
            // claim is only refused and logged.
        }

        // The descriptive fields say what the component reports about itself
        // and may legitimately change between connections, so a handshake
        // refreshes them; a peer exchange is a third party's account of them,
        // and it only fills in what the cache does not have.
        if (info->userAgent.empty() && !userAgent.empty()) {
            set_peer_userAgent(network, peer, userAgent);
            changed = true;
        }
        if (info->comment.empty() && !comment.empty()) {
            set_peer_comment(network, peer, comment);
            changed = true;
        }
    }

    return changed;
}

bool
PeerCache::remove(const std::string& network, const Peer& peer)
{
    const auto it = peers_.find(network);
    if (it == peers_.end())
        return false;
    const Peer key = normalize(peer);
    const auto pit = it->second.find(key);
    if (pit == it->second.end())
        return false;

    // Clean up the reverse index if this peer had an id.  Only this peer's own
    // binding goes: the same id on another address is another entry of the same
    // node and keeps its index entry, and the id (and the network) key is
    // dropped only when nothing is left bound to it.
    if (!pit->second.id.empty()) {
        auto ri = id_to_peer_.find(network);
        if (ri != id_to_peer_.end()) {
            const auto ids = ri->second.find(pit->second.id);
            if (ids != ri->second.end()) {
                ids->second.erase(key);
                if (ids->second.empty())
                    ri->second.erase(ids);
                if (ri->second.empty())
                    id_to_peer_.erase(ri);
            }
        }
    }

    it->second.erase(pit);
    if (it->second.empty())
        peers_.erase(it);
    request_save();
    return true;
}

void
PeerCache::request_save() const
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
        Log::info() << "PeerCache: " << size() << " peers changed; write to " << path_
                    << " deferred for up to " << (next_save_at_ - now)
                    << "s (the save interval is " << save_interval_seconds_ << "s)";
    }
}

void
PeerCache::save() const
{
    // Collect all network keys from both peers and identities.
    std::set<std::string> networks;
    for (const auto& entry : peers_)
        networks.insert(entry.first);
    for (const auto& entry : identities_)
        networks.insert(entry.first);

    nlohmann::json doc = nlohmann::json::object();
    for (const std::string& network : networks) {
        nlohmann::json arr = nlohmann::json::array();

        // Address-keyed peer entries.
        const auto pit = peers_.find(network);
        if (pit != peers_.end()) {
            for (const auto& peer_entry : pit->second)
                arr.push_back(peer_entry_to_json(peer_entry.first, peer_entry.second));
        }

        // Identity-only entries (no address/port).
        const auto iit = identities_.find(network);
        if (iit != identities_.end()) {
            for (const auto& id_entry : iit->second)
                arr.push_back(identity_entry_to_json(id_entry.second));
        }

        doc[network] = std::move(arr);
    }
    Log::info() << "PeerCache: saving " << size() << " peers to " << path_
                << (dirty_ ? " (covering coalesced changes)" : "");
    // Retries are spaced like new changes, so an unwritable directory is not
    // pounded once per mutation; only a successful write clears the pending
    // flag.
    next_save_at_ = dqvn::now() + save_interval_seconds_;
    try {
        dqvn::Platform::instance().write_file_atomic(path_, doc.dump(2) + "\n");
    } catch (const std::exception& e) {
        // The cache is derived state, never operator-authored configuration
        // (see the class comment), so failing to persist it must not take down
        // the node or client: the in-memory state stays authoritative and the
        // change stays pending, so a later save() retries it rather than
        // dropping it.  The failure is logged once rather than once per call,
        // which would otherwise flood the log.
        dirty_ = true;
        if (!save_failed_) {
            save_failed_ = true;
            Log::warn() << "PeerCache: cannot write " << path_ << ": "
                        << e.what() << "; keeping the peer cache in memory only";
        }
        return;
    }
    dirty_ = false;
    if (save_failed_) {
        save_failed_ = false;
        Log::info() << "PeerCache: writing " << path_ << " again";
    }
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
    PeerInfo& info = peer_info_ref(network, peer);
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    info.lastAttempt = now;
    ++info.connectAttemptCount;
    info.nextRetryAt = now + retry_backoff_seconds(info.connectAttemptCount);
    request_save();
}

void
PeerCache::record_connect(const std::string& network, const Peer& peer)
{
    PeerInfo& info = peer_info_ref(network, peer);
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    info.lastAttempt = now;
    info.lastConnect = now;
    // A success resets the failure counter and the retry gate: the peer is
    // immediately connectable again, and a later failure starts from the
    // shortest backoff rather than continuing an old, longer schedule.
    info.connectAttemptCount = 0;
    info.nextRetryAt = 0;
    ++info.connectSuccessCount;
    request_save();
}

PeerInfo&
PeerCache::peer_info_ref(const std::string& network, const Peer& peer)
{
    const Peer key = normalize(peer);
    auto& inner = peers_[network];
    auto it = inner.find(key);
    if (it == inner.end())
        it = inner.insert({key, PeerInfo{}}).first;
    return it->second;
}

PeerInfo*
PeerCache::cached_peer_info(const std::string& network, const Peer& peer)
{
    const auto net_it = peers_.find(network);
    if (net_it == peers_.end())
        return nullptr;
    const auto peer_it = net_it->second.find(normalize(peer));
    if (peer_it == net_it->second.end())
        return nullptr;
    return &peer_it->second;
}

void
PeerCache::index_peer_id(const std::string& network, const std::string& id,
                          const Peer& key)
{
    id_to_peer_[network][id].insert(key);
}

void
PeerCache::unindex_peer_id(const std::string& network, const std::string& id,
                            const Peer& key)
{
    const auto ri = id_to_peer_.find(network);
    if (ri == id_to_peer_.end())
        return;
    const auto ids = ri->second.find(id);
    if (ids == ri->second.end())
        return;
    ids->second.erase(key);
    if (ids->second.empty())
        ri->second.erase(ids);
    if (ri->second.empty())
        id_to_peer_.erase(ri);
}

const Peer*
PeerCache::indexed_peer(const std::string& network, const std::string& id) const
{
    const auto ri = id_to_peer_.find(network);
    if (ri == id_to_peer_.end())
        return nullptr;
    const auto ids = ri->second.find(id);
    if (ids == ri->second.end())
        return nullptr;
    const auto pit = peers_.find(network);
    if (pit == peers_.end())
        return nullptr;
    // The set is ordered by (address, port), so the first address that still has
    // an entry answers and the same id always resolves to the same peer.
    for (const Peer& key : ids->second) {
        const auto entry = pit->second.find(normalize(key));
        if (entry != pit->second.end())
            return &entry->first;
    }
    return nullptr;
}

std::size_t
PeerCache::demote_indexed_peers(const std::string& network,
                                 const std::string& id)
{
    const auto ri = id_to_peer_.find(network);
    if (ri == id_to_peer_.end())
        return 0;
    const auto ids = ri->second.find(id);
    if (ids == ri->second.end())
        return 0;

    // Copy the addresses before the index entry goes, and drop all of them: an
    // address left carrying an id the index no longer holds is an entry no
    // identity lookup can reach.
    const std::set<Peer> keys = ids->second;
    ri->second.erase(ids);
    if (ri->second.empty())
        id_to_peer_.erase(ri);

    std::size_t demoted = 0;
    const auto pit = peers_.find(network);
    if (pit == peers_.end())
        return 0;
    for (const Peer& key : keys) {
        const auto entry = pit->second.find(key);
        if (entry == pit->second.end())
            continue;
        entry->second.id.clear();
        entry->second.pubkey.clear();
        entry->second.userAgent.clear();
        entry->second.comment.clear();
        Log::warn() << "peer cache: demoted "
                    << format_address_port(key.address.to_string(), key.port)
                    << " to an address-only entry after its cached identity \"" << id
                    << "\" proved unusable";
        ++demoted;
    }
    return demoted;
}

void
PeerCache::set_peer_id(const std::string& network, const Peer& peer,
                        const std::string& id)
{
    // Nothing to persist when a cached peer already carries this id.  A peer
    // that is not cached yet still falls through and is created, as before.
    if (const PeerInfo* info = cached_peer_info(network, peer);
        info != nullptr && info->id == id)
        return;

    PeerInfo& peer_info = peer_info_ref(network, peer);

    // Update the reverse index.  The normalized peer key acts as the index
    // value so identity lookups (has_identity, identity_info) can find
    // address-keyed entries by id.  A binding is touched only when the id
    // actually changes -- a call that changes nothing leaves no empty index
    // behind -- and only this peer's binding is dropped, so another address
    // carrying the same id keeps its entry.
    const Peer key = normalize(peer);
    if (peer_info.id != id) {
        if (!peer_info.id.empty())
            unindex_peer_id(network, peer_info.id, key);
        if (!id.empty())
            index_peer_id(network, id, key);
        if (!peer_info.id.empty() && !id.empty()) {
            // Changing from one non-empty id to another: the address now answers
            // for a different node than the one the cache bound to it.  Nothing
            // here can tell a corrected entry from a claim that took an id over,
            // so the change is made and the conflict reported, rather than
            // rejected behind a caller that has already decided to make it.
            Log::warn() << "peer cache: re-identifying "
                        << format_address_port(peer.address.to_string(), peer.port)
                        << " from " << peer_info.id << " to " << id;
            // TODO: demote the trust in this peer: the id bound to this address
            // changed, so neither identity may be treated as verified until the
            // conflict is resolved.  Trust scoring is future work (proposal.md
            // M8); until it lands the change is made and the conflict logged.
        }
    }

    peer_info.id = id;
    request_save();
}

void
PeerCache::set_peer_pubkey(const std::string& network, const Peer& peer,
                           const std::string& pubkey)
{
    // Nothing to persist when a cached peer already holds this value.  A peer
    // that is not cached yet is still created, so the entry exists with the
    // key set even when the value is technically unchanged (empty to empty).
    const PeerInfo* existing = cached_peer_info(network, peer);
    const std::string old_pubkey =
        existing != nullptr ? existing->pubkey : std::string();
    if (existing != nullptr && existing->pubkey == pubkey)
        return;
    PeerInfo& info = peer_info_ref(network, peer);
    info.pubkey = pubkey;
    // The cache has pinned this key under TOFU, so its parse may be filed for
    // reuse under the id the address is bound to (none for an anonymous peer).
    KeyCache::instance().add_if_valid(info.id, pubkey);
    request_save();
    if (!pubkey.empty() && old_pubkey != pubkey)
        notify_key_added(info.id, pubkey);
}

void
PeerCache::set_peer_comment(const std::string& network, const Peer& peer,
                            const std::string& comment)
{
    const std::string safe = sanitize_log_text(comment, dqvn::kMaxPeerTextLength);
    if (const PeerInfo* info = cached_peer_info(network, peer);
        info != nullptr && info->comment == safe)
        return;
    peer_info_ref(network, peer).comment = safe;
    request_save();
}

void
PeerCache::set_peer_userAgent(const std::string& network, const Peer& peer,
                              const std::string& userAgent)
{
    const std::string safe = sanitize_log_text(userAgent, dqvn::kMaxPeerTextLength);
    if (const PeerInfo* info = cached_peer_info(network, peer);
        info != nullptr && info->userAgent == safe)
        return;
    peer_info_ref(network, peer).userAgent = safe;
    request_save();
}

void
PeerCache::set_peer_self(const std::string& network, const Peer& peer,
                         bool self)
{
    // Look up without inserting first: marking an uncached peer self would
    // create a bogus entry, and there is nothing to persist for a no-op.
    const auto net_it = peers_.find(network);
    if (net_it != peers_.end()) {
        const auto peer_it = net_it->second.find(normalize(peer));
        if (peer_it != net_it->second.end()) {
            if (peer_it->second.self == self)
                return;   // unchanged: no write
            peer_it->second.self = self;
            save();
            return;
        }
    }

    // Not cached: only a transition to self needs to insert the entry.  A
    // request to clear the flag on an uncached peer is a no-op.
    if (!self)
        return;
    peer_info_ref(network, peer).self = true;
    request_save();
}

bool
PeerCache::add_identity(const std::string& network, const std::string& id,
                         const std::string& pubkey,
                         const std::string& userAgent,
                         const std::string& comment)
{
    if (id.empty())
        return false;
    auto& inner = identities_[network];
    const auto result = inner.insert({id, PeerInfo{}});
    if (!result.second) {
        // Already cached: nothing is replaced (the key pinned on first use is
        // the trusted copy), but a first-contact record for a known id that
        // carries a different key is conflicting information about that node.
        if (!pubkey.empty() && !result.first->second.pubkey.empty()
            && result.first->second.pubkey != pubkey) {
            Log::warn() << "peer cache: node " << id << " is already pinned "
                        << "to a different public key; keeping the pinned key";
            // TODO: demote the trust in this peer: it presents an id the cache
            // binds to another key, so it must not be trusted as that node,
            // and the existing pin must not be treated as verified until the
            // conflict is resolved.  Trust scoring is future work
            // (proposal.md M8); until it lands the conflicting claim is only
            // refused and logged.
        }
        return false;  // already cached: no state change, no write
    }
    result.first->second.id = id;
    result.first->second.pubkey = pubkey;
    result.first->second.userAgent = sanitize_log_text(userAgent, dqvn::kMaxPeerTextLength);
    result.first->second.comment = sanitize_log_text(comment, dqvn::kMaxPeerTextLength);
    KeyCache::instance().add_if_valid(id, pubkey);
    request_save();
    if (!pubkey.empty())
        notify_key_added(id, pubkey);
    return true;
}

bool
PeerCache::has_identity(const std::string& network,
                         const std::string& id) const
{
    // Check identity-only records first.
    const auto it = identities_.find(network);
    if (it != identities_.end() && it->second.count(id) != 0)
        return true;
    // Then check the reverse index for address-keyed peers with this id.
    const auto ri = id_to_peer_.find(network);
    return ri != id_to_peer_.end() && ri->second.count(id) != 0;
}

std::optional<PeerInfo>
PeerCache::identity_info(const std::string& network,
                          const std::string& id) const
{
    // Check identity-only records first.
    const auto net_it = identities_.find(network);
    if (net_it != identities_.end()) {
        const auto id_it = net_it->second.find(id);
        if (id_it != net_it->second.end())
            return id_it->second;
    }
    // Then check address-keyed peers via the reverse index.  An id reachable at
    // several addresses answers with one of them (see indexed_peer), so the
    // entry returned is the same one whatever the order they were cached in.
    const Peer* const indexed = indexed_peer(network, id);
    if (indexed == nullptr)
        return std::nullopt;
    const auto pit = peers_.find(network);
    if (pit == peers_.end())
        return std::nullopt;
    const auto entry = pit->second.find(normalize(*indexed));
    if (entry == pit->second.end())
        return std::nullopt;
    return entry->second;
}

std::optional<PeerInfo>
PeerCache::identity_by_fingerprint(const std::string& network,
                                   const std::string& fingerprint) const
{
    if (fingerprint.empty())
        return std::nullopt;
    for (const auto& entry : identities(network)) {
        if (entry.first.empty() || entry.second.pubkey.empty())
            continue;
        if (fingerprint_of_public_key(entry.second.pubkey) == fingerprint) {
            Log::debug() << "peer cache: identity " << entry.first
                         << " found by fingerprint " << fingerprint;
            return entry.second;
        }
    }
    Log::debug() << "peer cache: no identity found by fingerprint "
                 << fingerprint;
    return std::nullopt;
}

std::map<std::string, PeerInfo>
PeerCache::identities(const std::string& network) const
{
    std::map<std::string, PeerInfo> result;

    // Identity-only records.
    const auto it = identities_.find(network);
    if (it != identities_.end())
        result = it->second;

    // Address-keyed peers with non-empty ids.
    const auto ri = id_to_peer_.find(network);
    if (ri != id_to_peer_.end()) {
        const auto pit = peers_.find(network);
        if (pit != peers_.end()) {
            for (const auto& id_entry : ri->second) {
                for (const Peer& indexed : id_entry.second) {
                    const auto entry = pit->second.find(normalize(indexed));
                    if (entry == pit->second.end())
                        continue;
                    // The id is reported once, at the lowest of its addresses,
                    // so a node reachable at several addresses contributes one
                    // identity rather than one per address.
                    result[id_entry.first] = entry->second;
                    break;
                }
            }
        }
    }

    return result;
}

bool
PeerCache::remove_identity(const std::string& network,
                            const std::string& id)
{
    // Both forms the id can be cached in are removed.  Dropping only the
    // identity-only record would leave an id the cache has been told to forget
    // answering has_identity() and identity_info() through an address-keyed
    // peer; the address entries themselves stay dialable, as demote_identity()
    // leaves them.
    bool removed = false;
    const auto it = identities_.find(network);
    if (it != identities_.end() && it->second.erase(id) != 0) {
        if (it->second.empty())
            identities_.erase(it);
        removed = true;
    }
    if (demote_indexed_peers(network, id) != 0)
        removed = true;

    if (removed) {
        KeyCache::instance().erase(id);
        request_save();
    }
    return removed;
}

bool
PeerCache::demote_identity(const std::string& network, const std::string& id)
{
    if (id.empty())
        return false;

    // An identity-only record has no address to keep, so removal is all there is to do.
    const auto it = identities_.find(network);
    if (it != identities_.end() && it->second.erase(id) != 0) {
        if (it->second.empty())
            identities_.erase(it);
        KeyCache::instance().erase(id);
        request_save();
        return true;
    }

    // Otherwise clear the identity fields of every address-keyed peer the
    // reverse index holds for the id, leaving the addresses and ports.
    if (demote_indexed_peers(network, id) == 0)
        return false;

    KeyCache::instance().erase(id);
    request_save();
    return true;
}

PeerInfo*
PeerCache::identity_info_ref(const std::string& network,
                              const std::string& id)
{
    // Identity-only records first: they are keyed by id directly.
    const auto net_it = identities_.find(network);
    if (net_it != identities_.end()) {
        const auto id_it = net_it->second.find(id);
        if (id_it != net_it->second.end())
            return &id_it->second;
    }
    // Then address-keyed peers via the reverse index.
    const Peer* const indexed = indexed_peer(network, id);
    if (indexed == nullptr)
        return nullptr;
    const auto pit = peers_.find(network);
    if (pit == peers_.end())
        return nullptr;
    const auto entry = pit->second.find(normalize(*indexed));
    if (entry == pit->second.end())
        return nullptr;
    return &entry->second;
}

void
PeerCache::set_identity_userAgent(const std::string& network,
                                   const std::string& id,
                                   const std::string& userAgent)
{
    if (id.empty() || userAgent.empty())
        return;
    PeerInfo* info = identity_info_ref(network, id);
    if (info == nullptr)
        return;
    const std::string safe = sanitize_log_text(userAgent, dqvn::kMaxPeerTextLength);
    if (info->userAgent == safe)
        return;   // unchanged: no write
    info->userAgent = safe;
    request_save();
}

void
PeerCache::set_identity_comment(const std::string& network,
                                 const std::string& id,
                                 const std::string& comment)
{
    if (id.empty() || comment.empty())
        return;
    PeerInfo* info = identity_info_ref(network, id);
    if (info == nullptr)
        return;
    const std::string safe = sanitize_log_text(comment, dqvn::kMaxPeerTextLength);
    if (info->comment == safe)
        return;   // unchanged: no write
    info->comment = safe;
    request_save();
}

bool
PeerCache::set_identity_pubkey(const std::string& network,
                                const std::string& id,
                                const std::string& pubkey)
{
    if (id.empty() || pubkey.empty())
        return false;
    PeerInfo* info = identity_info_ref(network, id);
    if (info == nullptr)
        return false;
    // TOFU invariant: an existing key is never replaced.
    if (!info->pubkey.empty())
        return false;
    info->pubkey = pubkey;
    KeyCache::instance().add_if_valid(id, pubkey);
    request_save();
    notify_key_added(id, pubkey);
    return true;
}

bool
PeerCache::clear_identity_pubkey(const std::string& network,
                                 const std::string& id)
{
    if (id.empty())
        return false;
    bool changed = false;
    const auto it = identities_.find(network);
    if (it != identities_.end()) {
        const auto id_it = it->second.find(id);
        if (id_it != it->second.end() && !id_it->second.pubkey.empty()) {
            id_it->second.pubkey.clear();
            changed = true;
        }
    }
    const auto pit = peers_.find(network);
    if (pit != peers_.end()) {
        for (auto& entry : pit->second) {
            if (entry.second.id == id && !entry.second.pubkey.empty()) {
                entry.second.pubkey.clear();
                changed = true;
            }
        }
    }
    if (!changed) {
        Log::debug() << "peer cache: clear_identity_pubkey: no key for identity "
                     << id;
        return false;
    }
    KeyCache::instance().erase(id);
    request_save();
    Log::info() << "peer cache: cleared the public key for identity " << id;
    return true;
}

void
PeerCache::set_key_added_callback(KeyAddedCallback cb)
{
    key_added_callback_ = std::move(cb);
}

void
PeerCache::notify_key_added(const std::string& id, const std::string& pubkey)
{
    if (!key_added_callback_ || pubkey.empty())
        return;
    const std::string fingerprint = fingerprint_of_public_key(pubkey);
    if (fingerprint.empty())
        return;
    Log::debug() << "peer cache: key added for identity \"" << id
                 << "\" fingerprint " << fingerprint;
    try {
        key_added_callback_(id, fingerprint);
    } catch (const std::exception& e) {
        Log::error() << "peer cache: key-added callback for " << id
                     << " failed: " << e.what();
    } catch (...) {
        Log::error() << "peer cache: key-added callback for " << id
                     << " failed with an unknown exception";
    }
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
              const std::string& hostname, uint16_t port,
              const std::vector<Peer>& self_identities)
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

    const std::set<Peer> self = self_identity_set(self_identities);

    std::size_t added = 0;
    for (const boost::asio::ip::address& address : addresses) {
        const Peer peer{address, port};
        // A seed name that resolves to one of this node's own advertised
        // identities is the node itself: never cache it as a peer.
        if (self.count(normalize(peer)) != 0) {
            Log::debug() << "peer discovery dns: skipping own identity "
                         << format_address_port(address.to_string(), port);
            continue;
        }
        if (cache.add(network, peer))
            ++added;
        Log::info() << "peer discovered: " << format_address_port(address.to_string(), port)
                    << " (dns " << hostname << ")";
    }
    return added;
}

std::size_t
add_fallback_seeds(PeerCache& cache, const std::string& network,
                   const std::vector<std::string>& seeds,
                   const std::vector<Peer>& self_identities)
{
    // Seeding from static fallbackSeeds is fully local: parse_advertise_addr
    // never touches the network and returns nullopt for anything malformed,
    // which is skipped with a warning so a bad entry cannot stop the node or
    // client from starting.  Every kept peer is logged, so the operator sees
    // what was seeded and what was skipped.
    const std::set<Peer> self = self_identity_set(self_identities);

    std::size_t added = 0;
    for (const std::string& seed : seeds) {
        const std::optional<Peer> peer = parse_advertise_addr(seed);
        if (!peer) {
            Log::warn() << "peer discovery fallback: skipping malformed seed \""
                        << seed << "\"";
            continue;
        }
        // A seed that is one of this node's own advertised identities is the
        // node itself: never cache it as a peer.
        if (self.count(normalize(*peer)) != 0) {
            Log::debug() << "peer discovery fallback: skipping own identity "
                         << format_address_port(peer->address.to_string(), peer->port);
            continue;
        }
        if (cache.add(network, *peer))
            ++added;
        Log::info() << "peer discovered: " << format_address_port(peer->address.to_string(), peer->port)
                    << " (fallback seed)";
    }
    return added;
}

std::size_t
seed_peers(PeerCache& cache, const std::string& network,
           const std::string& dns_hostname, uint16_t dns_port,
           const std::vector<std::string>& fallback_seeds,
           const std::vector<Peer>& self_identities)
{
    std::size_t total = 0;
    if (!dns_hostname.empty())
        total += add_dns_peers(cache, network, dns_hostname, dns_port,
                               self_identities);
    if (!fallback_seeds.empty())
        total += add_fallback_seeds(cache, network, fallback_seeds,
                                    self_identities);
    return total;
}

} // namespace dqvn
