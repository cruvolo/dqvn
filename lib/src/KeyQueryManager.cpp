// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "KeyQueryManager.h"

#include "Identity.h"
#include "Log.h"
#include "crypto/KeyPair.h"

#include <algorithm>
#include <memory>
#include <set>
#include <utility>

namespace dqvn
{

namespace
{

std::string
join_hops(const std::vector<std::string>& hops)
{
    std::string text;
    for (const std::string& hop : hops) {
        if (!text.empty())
            text += ',';
        text += hop;
    }
    return text;
}

bool
is_valid_key_fingerprint(const std::string& fingerprint)
{
    if (fingerprint.empty())
        return false;
    try {
        (void)crypto::KeyPair::fingerprint_bytes_from_wire(fingerprint);
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

std::string
validate_key_request_route(const KeyRequestRoute& route,
                           const std::string& local_id)
{
    if (!route.error.empty())
        return route.error;
    if (!is_valid_id(route.dest))
        return "key request route dest is not a valid id";
    if (route.hops.empty())
        return "key request route has no hops";
    if (route.hops.back() != route.dest)
        return "key request route does not end at the target";
    std::set<std::string> seen;
    for (const std::string& hop : route.hops) {
        if (!is_valid_id(hop))
            return "key request route hop is not a valid id";
        if (!local_id.empty() && hop == local_id)
            return "key request route would return through the local component";
        if (!seen.insert(hop).second)
            return "key request route repeats a component id";
    }
    if (route.hops.size() > static_cast<std::size_t>(Message::kMultihopTtl)) {
        return "key request route of " + std::to_string(route.hops.size())
            + " hop(s) exceeds the " + std::to_string(Message::kMultihopTtl)
            + "-hop ttl budget";
    }
    return std::string();
}

} // namespace

const char*
KeyIdentifier::type_token() const
{
    switch (type) {
    case Type::node:
        return "node";
    case Type::client:
        return "client";
    case Type::callsign:
        return "callsign";
    }
    return "node";
}

std::optional<KeyIdentifier::Type>
KeyIdentifier::type_from_token(const std::string& token)
{
    if (token == "node")
        return Type::node;
    if (token == "client")
        return Type::client;
    if (token == "callsign")
        return Type::callsign;
    return std::nullopt;
}

bool
KeyIdentifier::is_valid() const
{
    if (type == Type::callsign) {
        if (!id.empty())
            return false;
        return is_valid_key_fingerprint(fingerprint);
    }
    if (id.empty() && fingerprint.empty())
        return false;
    if (!id.empty()) {
        if (type == Type::node && !is_valid_node_id(id))
            return false;
        if (type == Type::client && !is_valid_client_id(id))
            return false;
    }
    if (!fingerprint.empty() && !is_valid_key_fingerprint(fingerprint))
        return false;
    return true;
}

std::string
KeyIdentifier::key_string() const
{
    return std::string(type_token()) + "|" + id + "|" + fingerprint;
}

bool
KeyIdentifier::operator==(const KeyIdentifier& other) const
{
    return type == other.type && id == other.id && fingerprint == other.fingerprint;
}

bool
KeyIdentifier::operator!=(const KeyIdentifier& other) const
{
    return !(*this == other);
}

bool
KeyIdentifier::operator<(const KeyIdentifier& other) const
{
    if (type != other.type)
        return static_cast<int>(type) < static_cast<int>(other.type);
    if (id != other.id)
        return id < other.id;
    return fingerprint < other.fingerprint;
}

bool
key_identifiers_match(const KeyIdentifier& a, const KeyIdentifier& b)
{
    if (a.type != b.type)
        return false;
    if (!a.id.empty() && !b.id.empty() && a.id == b.id)
        return true;
    if (!a.fingerprint.empty() && !b.fingerprint.empty()
        && a.fingerprint == b.fingerprint) {
        return true;
    }
    return false;
}

KeyRequestRoute
build_key_request_route(const Message& original,
                        const std::string& owner_id,
                        const std::string& local_id)
{
    KeyRequestRoute route;
    const MsgHeader& header = original.header();
    if (header.seenBy.empty()) {
        route.error = "original message has an empty seenBy";
        return route;
    }
    if (!is_valid_id(header.src)) {
        route.error = "original message src is not a valid id";
        return route;
    }
    if (header.seenBy.front() != header.src) {
        route.error = "original seenBy does not start with src";
        return route;
    }

    std::string target = header.src;
    std::size_t target_index = 0;
    if (!owner_id.empty()) {
        if (!is_valid_id(owner_id)) {
            route.error = "key owner id is not a valid id";
            return route;
        }
        const auto it = std::find(header.seenBy.begin(), header.seenBy.end(), owner_id);
        if (it != header.seenBy.end()) {
            target = owner_id;
            target_index = static_cast<std::size_t>(it - header.seenBy.begin());
        }
    }

    for (std::size_t i = header.seenBy.size(); i > target_index;) {
        --i;
        route.hops.push_back(header.seenBy[i]);
    }

    std::set<std::string> seen;
    for (const std::string& hop : route.hops) {
        if (!is_valid_id(hop)) {
            route.error = "route hop is not a valid id";
            route.hops.clear();
            return route;
        }
        if (!local_id.empty() && hop == local_id) {
            route.error = "route would return through the local component";
            route.hops.clear();
            return route;
        }
        if (!seen.insert(hop).second) {
            route.error = "route repeats a component id";
            route.hops.clear();
            return route;
        }
    }
    if (route.hops.size() > static_cast<std::size_t>(Message::kMultihopTtl)) {
        route.error = "route of " + std::to_string(route.hops.size())
            + " hop(s) exceeds the " + std::to_string(Message::kMultihopTtl)
            + "-hop ttl budget";
        route.hops.clear();
        return route;
    }
    route.dest = target;
    if (route.hops.empty() || route.hops.back() != route.dest) {
        route.error = "route does not end at the target";
        route.hops.clear();
        return route;
    }
    return route;
}

KeyRequestRoute
build_direct_key_request_route(const std::string& peer_id,
                               const std::string& local_id)
{
    KeyRequestRoute route;
    if (!is_valid_id(peer_id)) {
        route.error = "key request peer id is not a valid id";
        return route;
    }
    if (!local_id.empty() && peer_id == local_id) {
        route.error = "key request peer is the local component";
        return route;
    }
    route.dest = peer_id;
    route.hops.push_back(peer_id);
    return route;
}

KeyQueryManager::KeyQueryManager(boost::asio::io_context& io,
                                 const ComponentState& self,
                                 SendFunction send,
                                 std::chrono::seconds timeout)
    : self_(&self)
    , send_(std::move(send))
    , timeout_(timeout)
    , timer_(io)
{
}

KeyQueryManager::~KeyQueryManager()
{
    timer_.cancel();
}

void
KeyQueryManager::set_result_callback(ResultFunction cb)
{
    on_result_ = std::move(cb);
}

std::string
KeyQueryManager::coalesce_key(const KeyIdentifier& key,
                              const std::vector<std::string>& hops) const
{
    return key.key_string() + "|" + join_hops(hops);
}

std::string
KeyQueryManager::request_key(uint64_t waiter_id,
                             const KeyIdentifier& key,
                             const Message& original)
{
    expire_due();
    if (!key.is_valid()) {
        Log::warn() << "key query " << (self_ ? self_->id() : std::string())
                    << ": invalid key identifier " << key.key_string();
        return std::string();
    }
    if (!self_ || !self_->keypair()) {
        Log::error() << "key query: cannot request key: no local identity keypair";
        return std::string();
    }

    std::string owner_id;
    if (key.type != KeyIdentifier::Type::callsign && !key.id.empty())
        owner_id = key.id;
    const KeyRequestRoute route =
        build_key_request_route(original, owner_id, self_->id());
    if (!route.ok()) {
        Log::warn() << "key query " << self_->id() << ": cannot request "
                    << key.type_token() << " key " << key.key_string()
                    << ": " << route.error;
        return std::string();
    }
    return request_key_via(waiter_id, key, route);
}

std::string
KeyQueryManager::request_key_via(uint64_t waiter_id,
                                 const KeyIdentifier& key,
                                 const KeyRequestRoute& route)
{
    expire_due();
    if (!key.is_valid()) {
        Log::warn() << "key query " << (self_ ? self_->id() : std::string())
                    << ": invalid key identifier " << key.key_string();
        return std::string();
    }
    if (!self_ || !self_->keypair()) {
        Log::error() << "key query: cannot request key: no local identity keypair";
        return std::string();
    }
    const std::string route_error = validate_key_request_route(route, self_->id());
    if (!route_error.empty()) {
        Log::warn() << "key query " << self_->id() << ": cannot request "
                    << key.type_token() << " key " << key.key_string()
                    << ": " << route_error;
        return std::string();
    }

    const std::string coalesce = coalesce_key(key, route.hops);
    const auto existing = coalesce_.find(coalesce);
    if (existing != coalesce_.end()) {
        const auto req_it = requests_.find(existing->second);
        if (req_it != requests_.end()) {
            if (waiter_id != 0
                && std::find(req_it->second.waiters.begin(),
                             req_it->second.waiters.end(),
                             waiter_id) == req_it->second.waiters.end()) {
                req_it->second.waiters.push_back(waiter_id);
            }
            const auto new_deadline = std::chrono::steady_clock::now() + timeout_;
            if (new_deadline > req_it->second.deadline)
                req_it->second.deadline = new_deadline;
            Log::debug() << "key query " << self_->id()
                         << ": coalesced request for " << key.key_string()
                         << " onto keyReq_v1 " << req_it->second.msg_id
                         << " (waiter " << waiter_id << ", "
                         << req_it->second.waiters.size() << " waiter(s))";
            arm_timer();
            return req_it->second.msg_id;
        }
        coalesce_.erase(existing);
    }

    auto payload = std::make_unique<KeyReqPayload>();
    payload->type = key.type_token();
    if (key.type == KeyIdentifier::Type::callsign || key.id.empty())
        payload->reqFingerprint = key.fingerprint;
    else
        payload->reqId = key.id;
    const std::string payload_error = payload->validate();
    if (!payload_error.empty()) {
        Log::warn() << "key query " << self_->id() << ": cannot request key: "
                    << payload_error;
        return std::string();
    }

    std::unique_ptr<Message> request;
    try {
        request = std::make_unique<Message>(
            std::move(payload), *self_, route.dest, 0, route.hops);
    } catch (const std::exception& e) {
        Log::error() << "key query " << self_->id()
                     << ": cannot build keyReq_v1 for " << key.key_string()
                     << ": " << e.what();
        return std::string();
    }

    Outstanding entry;
    entry.msg_id = request->header().msgId;
    entry.key = key;
    entry.dest = route.dest;
    entry.hops = route.hops;
    entry.coalesce_key = coalesce;
    if (waiter_id != 0)
        entry.waiters.push_back(waiter_id);
    entry.deadline = std::chrono::steady_clock::now() + timeout_;
    const std::string msg_id = entry.msg_id;
    requests_.insert(std::make_pair(msg_id, std::move(entry)));
    coalesce_.insert(std::make_pair(coalesce, msg_id));
    arm_timer();

    Log::info() << "key query " << self_->id() << ": sending keyReq_v1 "
                << msg_id << " for " << key.type_token() << " key "
                << key.key_string() << " to " << route.dest << " via "
                << join_hops(route.hops);
    if (!send_) {
        Log::warn() << "key query " << self_->id()
                    << ": no keyReq send callback is installed";
        return msg_id;
    }
    try {
        if (!send_(*request)) {
            Log::warn() << "key query " << self_->id()
                        << ": keyReq_v1 " << msg_id << " could not be sent";
        } else {
            Log::debug() << "key query " << self_->id()
                         << ": keyReq_v1 " << msg_id << " handed to transport";
        }
    } catch (const std::exception& e) {
        Log::error() << "key query " << self_->id()
                     << ": sending keyReq_v1 " << msg_id << " threw: "
                     << e.what();
    } catch (...) {
        Log::error() << "key query " << self_->id()
                     << ": sending keyReq_v1 " << msg_id
                     << " threw an unknown exception";
    }
    return msg_id;
}

void
KeyQueryManager::remove_waiter(uint64_t waiter_id)
{
    if (waiter_id == 0)
        return;
    for (auto& item : requests_) {
        auto& waiters = item.second.waiters;
        const auto before = waiters.size();
        waiters.erase(std::remove(waiters.begin(), waiters.end(), waiter_id),
                      waiters.end());
        if (waiters.size() != before) {
            Log::debug() << "key query " << (self_ ? self_->id() : std::string())
                         << ": removed waiter " << waiter_id << " from keyReq_v1 "
                         << item.first << " (" << waiters.size()
                         << " waiter(s) remain)";
        }
    }
}

void
KeyQueryManager::notify_waiters(const Outstanding& request,
                                bool success,
                                const std::string& detail)
{
    if (!on_result_)
        return;
    for (const uint64_t waiter_id : request.waiters) {
        if (waiter_id == 0)
            continue;
        try {
            on_result_(waiter_id, request.key, success, detail);
        } catch (const std::exception& e) {
            Log::error() << "key query " << (self_ ? self_->id() : std::string())
                         << ": result callback for waiter " << waiter_id
                         << " threw: " << e.what();
        } catch (...) {
            Log::error() << "key query " << (self_ ? self_->id() : std::string())
                         << ": result callback for waiter " << waiter_id
                         << " threw an unknown exception";
        }
    }
}

bool
KeyQueryManager::complete_request(const std::string& msg_id,
                                  bool success,
                                  const std::string& detail)
{
    const auto it = requests_.find(msg_id);
    if (it == requests_.end())
        return false;
    const Outstanding request = it->second;
    requests_.erase(it);
    const auto coal = coalesce_.find(request.coalesce_key);
    if (coal != coalesce_.end() && coal->second == msg_id)
        coalesce_.erase(coal);
    // Re-arm the request deadline timer for the requests that remain, or
    // cancel it when none is outstanding so an idle io_context can finish.
    if (requests_.empty())
        timer_.cancel();
    else
        arm_timer();
    Log::debug() << "key query " << (self_ ? self_->id() : std::string())
                 << ": completing keyReq_v1 " << msg_id << " for "
                 << request.key.key_string() << " ("
                 << (success ? "success" : "failure") << ", "
                 << request.waiters.size() << " waiter(s))"
                 << (detail.empty() ? std::string() : " detail: " + detail);
    notify_waiters(request, success, detail);
    return true;
}

bool
KeyQueryManager::on_response(const std::string& in_response_to)
{
    expire_due();
    if (!complete_request(in_response_to, true, std::string())) {
        const std::string self_id = self_ ? self_->id() : std::string();
        Log::warn() << "key query " << self_id
                    << ": unsolicited or unknown keyResp_v1 inResponseTo \""
                    << in_response_to << "\"; dropping";
        return false;
    }
    return true;
}

bool
KeyQueryManager::on_error(const std::string& in_response_to,
                          int error_num,
                          const std::string& error_msg)
{
    // No retry or fallback to another peer or route is attempted here.  Future
    // work in #106 (T57b) should revise this error handling when fallback and
    // retry are added.
    expire_due();
    const std::string detail = "error " + std::to_string(error_num) + ": "
        + error_msg;
    if (!complete_request(in_response_to, false, detail)) {
        const std::string self_id = self_ ? self_->id() : std::string();
        Log::debug() << "key query " << self_id
                     << ": error_v1 inResponseTo \"" << in_response_to
                     << "\" matches no outstanding key request";
        return false;
    }
    return true;
}

std::size_t
KeyQueryManager::notify_key_available(const KeyIdentifier& key)
{
    expire_due();
    std::vector<std::string> matching;
    for (const auto& item : requests_) {
        if (key_identifiers_match(item.second.key, key))
            matching.push_back(item.first);
    }
    std::size_t completed = 0;
    for (const std::string& msg_id : matching) {
        if (complete_request(msg_id, true, "key available"))
            ++completed;
    }
    Log::debug() << "key query " << (self_ ? self_->id() : std::string())
                 << ": key " << key.key_string()
                 << " became available; completed " << completed
                 << " matching request(s)";
    return completed;
}

std::optional<KeyQueryManager::RequestInfo>
KeyQueryManager::request_info(const std::string& msg_id) const
{
    const auto it = requests_.find(msg_id);
    if (it == requests_.end())
        return std::nullopt;
    RequestInfo info;
    info.msg_id = it->second.msg_id;
    info.key = it->second.key;
    info.dest = it->second.dest;
    info.hops = it->second.hops;
    return info;
}

std::size_t
KeyQueryManager::outstanding_count() const
{
    return requests_.size();
}

std::chrono::seconds
KeyQueryManager::timeout() const
{
    return timeout_;
}

void
KeyQueryManager::cancel_all()
{
    const std::size_t dropped = requests_.size();
    requests_.clear();
    coalesce_.clear();
    timer_.cancel();
    if (dropped > 0) {
        Log::info() << "key query " << (self_ ? self_->id() : std::string())
                    << ": cancelled " << dropped
                    << " outstanding key request(s)";
    }
}

void
KeyQueryManager::expire_due()
{
    // Requests are dropped on timeout with no retry or fallback; #106 (T57b)
    // adds retry/fallback and should revise this timeout path.
    const auto now = std::chrono::steady_clock::now();
    std::vector<std::string> expired;
    for (const auto& item : requests_) {
        if (item.second.deadline <= now)
            expired.push_back(item.first);
    }
    for (const std::string& msg_id : expired) {
        const auto it = requests_.find(msg_id);
        if (it == requests_.end())
            continue;
        const std::string self_id = self_ ? self_->id() : std::string();
        Log::warn() << "key query " << self_id << ": keyReq_v1 " << msg_id
                    << " timed out with no response";
        const std::string coalesce = it->second.coalesce_key;
        requests_.erase(it);
        const auto coal = coalesce_.find(coalesce);
        if (coal != coalesce_.end() && coal->second == msg_id)
            coalesce_.erase(coal);
    }
    if (requests_.empty())
        timer_.cancel();
    else if (!expired.empty())
        arm_timer();
}

void
KeyQueryManager::arm_timer()
{
    if (requests_.empty())
        return;
    std::chrono::steady_clock::time_point earliest = requests_.begin()->second.deadline;
    for (const auto& item : requests_) {
        if (item.second.deadline < earliest)
            earliest = item.second.deadline;
    }
    timer_.expires_at(earliest);
    timer_.async_wait(std::bind(&KeyQueryManager::on_timer,
                                this,
                                std::placeholders::_1));
}

void
KeyQueryManager::on_timer(const boost::system::error_code& ec)
{
    if (ec)
        return;
    expire_due();
    arm_timer();
}

} // namespace dqvn
