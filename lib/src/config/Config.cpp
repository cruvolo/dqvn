// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "Config.h"

#include "Util.h"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "DefaultConfig.h"
#include "Log.h"
#include "Platform.h"

#include "crypto/Ed25519KeyPair.h"

using dqvn::Log;

namespace dqvn::config
{

namespace
{

// Filename of the configuration file, in the platform configuration directory.
const char kConfigFilename[] = "config.jsonc";

// The built-in default configuration, the base64-encoded config-default.jsonc
// embedded by the build (see lib/src/config/Makefile, "make derived").  Returns
// the decoded JSONC text, comments and all, which is what gets written to disk
// when no configuration file exists yet.
std::string
default_config_text()
{
    const std::vector<uint8_t> bytes = dqvn::Base64::decode(dqvn::config::defaultConfig);
    return std::string(bytes.begin(), bytes.end());
}

// Parse `text` as JSON, accepting // and /* */ comments: the configuration
// files are jsonc so the shipped default can carry documentation.  The fourth
// argument to parse() is ignore_comments.  Throws nlohmann::json::parse_error
// (derived from std::exception) on malformed input.
nlohmann::json
parse_jsonc(const std::string& text)
{
    return nlohmann::json::parse(text, nullptr, true, true);
}

// The built-in default configuration as a JSON document, parsed once and
// cached (function-local statics are initialized thread-safely).  This is the
// source of the default values below: a default lives in config-default.jsonc,
// not in this code, so changing one is a one-line edit to that file.
const nlohmann::json&
default_document()
{
    static const nlohmann::json document = parse_jsonc(default_config_text());
    return document;
}

// The default configuration's configured network profile: the "networks"
// entry whose "name" matches the default document's top-level "network" field
// ("test" in the shipped default).  Network-level defaults (IRC server port,
// bucket size, bucket count) are taken from this profile, so again
// config-default.jsonc is the one place such a default changes.  The default
// document is a static, so the returned pointer stays valid for the program's
// lifetime.  Returns nullptr if the default configuration has no configured
// network (a config-authoring bug).
const nlohmann::json*
default_configured_network()
{
    const nlohmann::json& def = default_document();
    if (!def.is_object() || !def.contains("networks") || !def["networks"].is_array())
        return nullptr;
    const std::string name = def.value("network", std::string());
    for (const nlohmann::json& network : def["networks"]) {
        if (network.value("name", std::string()) == name)
            return &network;
    }
    return nullptr;
}

// A network-parameter default (bucket size, bucket count) from the default
// configured network in config-default.jsonc.  Throws std::invalid_argument if
// the default configuration does not provide `key`: the JSON is the source of
// truth for these values, so there is no hardcoded fallback.
int
default_network_int(const char* key)
{
    const nlohmann::json* network = default_configured_network();
    if (!network)
        throw std::invalid_argument(
            "Config: default configuration has no configured network to source network defaults from");
    const auto it = network->find(key);
    if (it == network->end() || !it->is_number_integer())
        throw std::invalid_argument(
            std::string("Config: default configuration's configured network defines no integer \"")
            + key + "\"");
    return it->get<int>();
}

// The IRC server port default, from the default configured network's "irc"
// object in config-default.jsonc.  Throws std::invalid_argument if the default
// configuration does not provide one, for the same reason as default_network_int().
int
default_irc_server_port()
{
    const nlohmann::json* network = default_configured_network();
    if (!network)
        throw std::invalid_argument(
            "Config: default configuration has no configured network to source IRC defaults from");
    const auto it = network->find("irc");
    if (it == network->end() || !it->is_object() || !it->contains("serverPort")
        || !(*it)["serverPort"].is_number_integer()) {
        throw std::invalid_argument(
            "Config: default configuration's configured network defines no integer IRC server port");
    }
    return (*it)["serverPort"].get<int>();
}

// The default node nick prefix, from the default configured network's "irc"
// object in config-default.jsonc.  Throws std::invalid_argument if the default
// configuration does not provide one.
std::string
default_irc_nick_node_prefix()
{
    const nlohmann::json* network = default_configured_network();
    if (!network)
        throw std::invalid_argument(
            "Config: default configuration has no configured network to source IRC defaults from");
    const auto it = network->find("irc");
    if (it == network->end() || !it->is_object() || !it->contains("nickNodePrefix")
        || !(*it)["nickNodePrefix"].is_string()) {
        throw std::invalid_argument(
            "Config: default configuration's configured network defines no nick node prefix");
    }
    return (*it)["nickNodePrefix"].get<std::string>();
}

// The default client nick prefix, from the default configured network's "irc"
// object in config-default.jsonc.  Throws std::invalid_argument if the default
// configuration does not provide one.
std::string
default_irc_nick_client_prefix()
{
    const nlohmann::json* network = default_configured_network();
    if (!network)
        throw std::invalid_argument(
            "Config: default configuration has no configured network to source IRC defaults from");
    const auto it = network->find("irc");
    if (it == network->end() || !it->is_object() || !it->contains("nickClientPrefix")
        || !(*it)["nickClientPrefix"].is_string()) {
        throw std::invalid_argument(
            "Config: default configuration's configured network defines no nick client prefix");
    }
    return (*it)["nickClientPrefix"].get<std::string>();
}

// Read the entire file into a string.  Throws std::runtime_error on failure.
std::string
read_file(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw std::runtime_error("Config: cannot open " + path + " for reading");
    std::ostringstream contents;
    contents << in.rdbuf();
    if (in.bad())
        throw std::runtime_error("Config: failed to read " + path);
    return contents.str();
}

// True when the document holds either identity private key.  Such a file must
// be readable by its owner alone; a file without keys may be readable by
// others deliberately, so it is left alone.
bool
key_present(const nlohmann::json& document, const char* parent, const char* key)
{
    if (!document.contains(parent) || !document[parent].is_object()
        || !document[parent].contains(key) || !document[parent][key].is_string()) {
        return false;
    }
    return !document[parent][key].get<std::string>().empty();
}

bool
document_has_private_key(const nlohmann::json& document)
{
    return key_present(document, "node", "nodeKeyPair")
        || key_present(document, "client", "clientKeyPair");
}

// Map one config-file hash profile entry (nested "params" object) to a
// dqvn::HashProfile.  The config file names the memory cost "memory_mib";
// "mem_mib" (the name used by protocol.md's networkParams) is accepted as an
// alias.  Throws std::invalid_argument (via HashProfile::from_json) for an
// invalid entry.
dqvn::HashProfile
hash_profile_from_json(const nlohmann::json& j)
{
    nlohmann::json flat = j;
    const nlohmann::json params = j.value("params", nlohmann::json::object());
    flat["version"] = params.value("version", "");
    flat["iterations"] = params.value("iterations", 0);
    flat["memory_mib"] = params.value("memory_mib", params.value("mem_mib", 0));
    flat["parallelism"] = params.value("parallelism", 0);
    flat["salt"] = params.value("salt", "");
    return dqvn::HashProfile::from_json(flat);
}

// The inverse of hash_profile_from_json(): one dqvn::HashProfile back to the
// config file's nested "params" form.
nlohmann::json
hash_profile_to_json(const dqvn::HashProfile& profile)
{
    nlohmann::json j;
    j["first_year"] = profile.first_year;
    j["last_year"] = profile.last_year;
    j["algorithm"] = profile.algorithm;
    nlohmann::json params;
    params["version"] = profile.version;
    params["iterations"] = profile.iterations;
    params["memory_mib"] = profile.memory_mib;
    params["parallelism"] = profile.parallelism;
    params["salt"] = profile.salt;
    j["params"] = params;
    return j;
}

} // namespace

std::string
Config::config_dir()
{
    return dqvn::Platform::instance().config_directory();
}

std::string
Config::config_path()
{
    return (std::filesystem::path(config_dir()) / kConfigFilename).string();
}

std::string
Config::resolve_placeholders(const std::string& value)
{
    static const char kPlaceholder[] = "%%CONFIGDIR%%";
    std::string result;
    result.reserve(value.size());
    std::size_t pos = 0;
    while (pos < value.size()) {
        const std::size_t found = value.find(kPlaceholder, pos);
        if (found == std::string::npos) {
            result.append(value, pos, std::string::npos);
            break;
        }
        result.append(value, pos, found - pos);
        result += config_dir();
        pos = found + sizeof(kPlaceholder) - 1;
    }
    return result;
}

std::string
Config::resolve_callsign_placeholders(const std::string& value) const
{
    static const char kPlaceholder[] = "%%CALLSIGN%%";
    std::string result;
    result.reserve(value.size());
    std::size_t pos = 0;
    while (pos < value.size()) {
        const std::size_t found = value.find(kPlaceholder, pos);
        if (found == std::string::npos) {
            result.append(value, pos, std::string::npos);
            break;
        }
        result.append(value, pos, found - pos);
        const std::string cs = callsign();
        if (cs.empty()) {
            // No callsign configured; leave %%CALLSIGN%% in place.
            result += kPlaceholder;
        } else {
            result += cs;
        }
        pos = found + sizeof(kPlaceholder) - 1;
    }
    return result;
}

Config::Config(const std::string& path)
{
    load(path);
}

void
Config::load(const std::string& path)
{
    // When no configuration file exists yet, write the built-in default so the
    // operator starts from a documented, commented file on first run.
    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (ec)
        throw std::runtime_error("Config: cannot check " + path + ": " + ec.message());
    if (!exists) {
        Log::info() << "Writing default configuration to " << path;
        dqvn::Platform::instance().write_file_atomic(path, default_config_text());
    }

    Log::info() << "Loading configuration from " << path;

    nlohmann::json loaded;
    try {
        loaded = parse_jsonc(read_file(path));
    } catch (const nlohmann::json::exception& e) {
        throw std::runtime_error("Config: cannot parse " + path + ": " + e.what());
    } catch (const std::exception& e) {
        throw std::runtime_error("Config: cannot read " + path + ": " + e.what());
    }

    // Merge the loaded values over the built-in defaults (RFC 7396 merge
    // patch): a field the file sets overrides its default, arrays are replaced
    // wholesale, and a field the file omits keeps its default.  A top-level
    // null deletes the key, so a user can clear an optional field by setting it
    // to null.
    nlohmann::json merged = default_document();
    try {
        merged.merge_patch(loaded);
    } catch (const std::exception& e) {
        throw std::runtime_error("Config: cannot merge " + path + ": " + e.what());
    }
    document_ = std::move(merged);

    // Validate up front so every getter is safe to call after load().
    try {
        validate();
    } catch (const std::exception& e) {
        throw std::runtime_error("Config: invalid configuration in " + path + ": " + e.what());
    }

    // A configuration written by an earlier release may hold the private key
    // in a world-readable file.  Writes through write_file_atomic() now create
    // 0600 and the rename carries that mode to the destination, but a node
    // that already has an identity never rewrites the file, so tighten it here
    // as well.  Only files that actually carry a key are touched: a key-less
    // configuration may have been made readable deliberately.  The platform
    // decides whether the file is already owner-only; on Windows it always is,
    // since access there is governed by the inherited ACL rather than a mode.
    if (document_has_private_key(document_)
        && !dqvn::Platform::instance().file_is_private(path)) {
        if (dqvn::Platform::instance().make_file_private(path))
            Log::warn() << "Config: tightened permissions on " << path
                        << " (it held a private key and was readable by others)";
        else
            Log::warn() << "Config: cannot restrict permissions on " << path
                        << ": " << std::strerror(errno);
    }

    // Report the effective settings an operator looks for at startup.  The
    // log directory is the resolved path, %%CONFIGDIR%% expanded, since that is
    // what gets created and written to.
    Log::info() << "Using network profile \"" << network() << "\"";
    Log::info() << "Node log directory: " << node_log_dir();
}

void
Config::save(const std::string& path) const
{
    Log::info() << "Saving configuration to " << path;
    dqvn::Platform::instance().write_file_atomic(path, document_.dump(2) + "\n");
}

std::string
Config::network() const
{
    // The merged document always carries the default from config-default.jsonc;
    // the fallback only guards a document that was never merged.
    return document_.value("network",
                           default_document().value("network", std::string()));
}

void
Config::set_network(const std::string& network)
{
    document_["network"] = network;
}

std::string
Config::callsign() const
{
    return document_.value("callsign", std::string());
}

void
Config::set_callsign(const std::string& callsign)
{
    document_["callsign"] = callsign;
}

void
Config::clear_callsign()
{
    document_.erase("callsign");
}

std::string
Config::node_listen_addr() const
{
    // The "IP_ADDR_ANY" default lives in config-default.jsonc, not here.
    return document_["node"].value(
        "listenAddr", default_document()["node"].value("listenAddr", std::string()));
}

void
Config::set_node_listen_addr(const std::string& addr)
{
    document_["node"]["listenAddr"] = addr;
}

std::optional<int>
Config::node_listen_port() const
{
    const nlohmann::json& node = document_["node"];
    if (!node.contains("listenPort") || node["listenPort"].is_null())
        return std::nullopt;
    return node["listenPort"].get<int>();
}

void
Config::set_node_listen_port(int port)
{
    document_["node"]["listenPort"] = port;
}

void
Config::clear_node_listen_port()
{
    document_["node"].erase("listenPort");
}

std::vector<std::string>
Config::node_advertise_addrs() const
{
    const nlohmann::json& node = document_["node"];
    if (!node.contains("advertiseAddr") || node["advertiseAddr"].is_null())
        return {};
    return node["advertiseAddr"].get<std::vector<std::string>>();
}

void
Config::set_node_advertise_addrs(const std::vector<std::string>& addrs)
{
    document_["node"]["advertiseAddr"] = addrs;
}

void
Config::clear_node_advertise_addrs()
{
    document_["node"].erase("advertiseAddr");
}

bool
Config::node_has_advertise_addrs() const
{
    // The null guard is defensive: RFC 7396 merge_patch turns a null value
    // into a key deletion at load time, so a null cannot survive into the
    // merged document.
    const nlohmann::json& node = document_["node"];
    return node.contains("advertiseAddr") && !node["advertiseAddr"].is_null();
}

std::string
Config::node_log_dir() const
{
    // The "%%CONFIGDIR%%/logs" default lives in config-default.jsonc, not here.
    return resolve_placeholders(document_["node"].value(
        "logDir", default_document()["node"].value("logDir", std::string())));
}

void
Config::set_node_log_dir(const std::string& dir)
{
    document_["node"]["logDir"] = dir;
}

int
Config::node_hello_timeout() const
{
    return document_["node"].value(
        "helloTimeout", default_document()["node"].value("helloTimeout", 10));
}

void
Config::set_node_hello_timeout(int seconds)
{
    document_["node"]["helloTimeout"] = seconds;
}

int
Config::node_max_retries() const
{
    return document_["node"].value(
        "maxRetries", default_document()["node"].value("maxRetries", 3));
}

void
Config::set_node_max_retries(int retries)
{
    document_["node"]["maxRetries"] = retries;
}

int
Config::node_tcp_timeout() const
{
    return document_["node"].value(
        "tcpTimeout", default_document()["node"].value("tcpTimeout", 5));
}

void
Config::set_node_tcp_timeout(int seconds)
{
    document_["node"]["tcpTimeout"] = seconds;
}

int
Config::node_idle_ping_interval() const
{
    return document_["node"].value(
        "idlePingInterval", default_document()["node"].value("idlePingInterval", 60));
}

void
Config::set_node_idle_ping_interval(int seconds)
{
    document_["node"]["idlePingInterval"] = seconds;
}

int
Config::node_idle_ping_timeout() const
{
    return document_["node"].value(
        "idlePingTimeout", default_document()["node"].value("idlePingTimeout", 90));
}

void
Config::set_node_idle_ping_timeout(int seconds)
{
    document_["node"]["idlePingTimeout"] = seconds;
}

int
Config::node_pong_timeout() const
{
    return document_["node"].value(
        "pongTimeout", default_document()["node"].value("pongTimeout", 30));
}

void
Config::set_node_pong_timeout(int seconds)
{
    document_["node"]["pongTimeout"] = seconds;
}

int
Config::node_max_clock_skew() const
{
    return document_["node"].value(
        "maxClockSkew", default_document()["node"].value("maxClockSkew", 60));
}

void
Config::set_node_max_clock_skew(int seconds)
{
    document_["node"]["maxClockSkew"] = seconds;
}

int
Config::node_max_nodes() const
{
    return document_["node"].value(
        "maxNodes", default_document()["node"].value("maxNodes", 30));
}

void
Config::set_node_max_nodes(int count)
{
    document_["node"]["maxNodes"] = count;
}

int
Config::node_write_queue_max_bytes() const
{
    return document_["node"].value(
        "writeQueueMaxBytes",
        default_document()["node"].value("writeQueueMaxBytes", 262144));
}

void
Config::set_node_write_queue_max_bytes(int bytes)
{
    document_["node"]["writeQueueMaxBytes"] = bytes;
}

int
Config::node_write_queue_max_frames() const
{
    return document_["node"].value(
        "writeQueueMaxFrames",
        default_document()["node"].value("writeQueueMaxFrames", 512));
}

void
Config::set_node_write_queue_max_frames(int frames)
{
    document_["node"]["writeQueueMaxFrames"] = frames;
}

int
Config::node_max_clients() const
{
    return document_["node"].value(
        "maxClients", default_document()["node"].value("maxClients", 30));
}

void
Config::set_node_max_clients(int count)
{
    document_["node"]["maxClients"] = count;
}

int
Config::node_max_ttl() const
{
    return document_["node"].value(
        "maxTtl", default_document()["node"].value("maxTtl", 30));
}

void
Config::set_node_max_ttl(int ttl)
{
    document_["node"]["maxTtl"] = ttl;
}

int
Config::node_num_message_ids_tracked() const
{
    return document_["node"].value(
        "numMessageIdsTracked",
        default_document()["node"].value("numMessageIdsTracked", 8192));
}

void
Config::set_node_num_message_ids_tracked(int count)
{
    document_["node"]["numMessageIdsTracked"] = count;
}

int
Config::node_num_nonces_tracked() const
{
    return document_["node"].value(
        "numNoncesTracked", default_document()["node"].value("numNoncesTracked", 8192));
}

void
Config::set_node_num_nonces_tracked(int count)
{
    document_["node"]["numNoncesTracked"] = count;
}

int
Config::node_closed_node_retention() const
{
    return document_["node"].value(
        "closedNodeRetention",
        default_document()["node"].value("closedNodeRetention", 60));
}

void
Config::set_node_closed_node_retention(int seconds)
{
    document_["node"]["closedNodeRetention"] = seconds;
}

int
Config::node_peer_discovery_interval() const
{
    return document_["node"].value(
        "peerDiscoveryInterval",
        default_document()["node"].value("peerDiscoveryInterval", 300));
}

void
Config::set_node_peer_discovery_interval(int seconds)
{
    document_["node"]["peerDiscoveryInterval"] = seconds;
}

std::string
Config::node_comment_raw() const
{
    return document_["node"].value(
        "comment", default_document()["node"].value("comment", std::string()));
}

std::string
Config::node_comment() const
{
    const std::string raw = node_comment_raw();
    if (raw.empty())
        return raw;
    return resolve_callsign_placeholders(raw);
}

void
Config::set_node_comment(const std::string& comment)
{
    document_["node"]["comment"] = comment;
}

void
Config::clear_node_comment()
{
    document_["node"].erase("comment");
}

std::string
Config::node_id() const
{
    const nlohmann::json& node = document_["node"];
    if (!node.contains("nodeId") || node["nodeId"].is_null())
        return std::string();
    return node["nodeId"].get<std::string>();
}

void
Config::set_node_id(const std::string& id)
{
    document_["node"]["nodeId"] = id;
}

std::string
Config::node_key_pair() const
{
    const nlohmann::json& node = document_["node"];
    if (!node.contains("nodeKeyPair") || node["nodeKeyPair"].is_null())
        return std::string();
    return node["nodeKeyPair"].get<std::string>();
}

void
Config::set_node_key_pair(const std::string& pem)
{
    document_["node"]["nodeKeyPair"] = pem;
}

std::optional<int>
Config::client_assume_port() const
{
    const nlohmann::json& client = document_["client"];
    if (!client.contains("assumePort") || client["assumePort"].is_null())
        return std::nullopt;
    return client["assumePort"].get<int>();
}

void
Config::set_client_assume_port(int port)
{
    document_["client"]["assumePort"] = port;
}

void
Config::clear_client_assume_port()
{
    document_["client"].erase("assumePort");
}

int
Config::client_hello_timeout() const
{
    return document_["client"].value(
        "helloTimeout", default_document()["client"].value("helloTimeout", 10));
}

void
Config::set_client_hello_timeout(int seconds)
{
    document_["client"]["helloTimeout"] = seconds;
}

int
Config::client_max_retries() const
{
    return document_["client"].value(
        "maxRetries", default_document()["client"].value("maxRetries", 3));
}

void
Config::set_client_max_retries(int retries)
{
    document_["client"]["maxRetries"] = retries;
}

int
Config::client_tcp_timeout() const
{
    return document_["client"].value(
        "tcpTimeout", default_document()["client"].value("tcpTimeout", 5));
}

void
Config::set_client_tcp_timeout(int seconds)
{
    document_["client"]["tcpTimeout"] = seconds;
}

int
Config::client_idle_ping_timeout() const
{
    return document_["client"].value(
        "idlePingTimeout", default_document()["client"].value("idlePingTimeout", 90));
}

void
Config::set_client_idle_ping_timeout(int seconds)
{
    document_["client"]["idlePingTimeout"] = seconds;
}

int
Config::client_pong_timeout() const
{
    return document_["client"].value(
        "pongTimeout", default_document()["client"].value("pongTimeout", 30));
}

void
Config::set_client_pong_timeout(int seconds)
{
    document_["client"]["pongTimeout"] = seconds;
}

int
Config::client_peer_discovery_interval() const
{
    return document_["client"].value(
        "peerDiscoveryInterval",
        default_document()["client"].value("peerDiscoveryInterval", 300));
}

int
Config::client_write_queue_max_bytes() const
{
    return document_["client"].value(
        "writeQueueMaxBytes",
        default_document()["client"].value("writeQueueMaxBytes", 262144));
}

void
Config::set_client_write_queue_max_bytes(int bytes)
{
    document_["client"]["writeQueueMaxBytes"] = bytes;
}

int
Config::client_write_queue_max_frames() const
{
    return document_["client"].value(
        "writeQueueMaxFrames",
        default_document()["client"].value("writeQueueMaxFrames", 512));
}

void
Config::set_client_write_queue_max_frames(int frames)
{
    document_["client"]["writeQueueMaxFrames"] = frames;
}

void
Config::set_client_peer_discovery_interval(int seconds)
{
    document_["client"]["peerDiscoveryInterval"] = seconds;
}

int
Config::client_initial_ttl_multihop() const
{
    return document_["client"].value(
        "initialTtlMultihop",
        default_document()["client"].value("initialTtlMultihop", 30));
}

void
Config::set_client_initial_ttl_multihop(int ttl)
{
    document_["client"]["initialTtlMultihop"] = ttl;
}

int
Config::client_num_message_ids_tracked() const
{
    return document_["client"].value(
        "numMessageIdsTracked",
        default_document()["client"].value("numMessageIdsTracked", 8192));
}

void
Config::set_client_num_message_ids_tracked(int count)
{
    document_["client"]["numMessageIdsTracked"] = count;
}

int
Config::client_num_nonces_tracked() const
{
    return document_["client"].value(
        "numNoncesTracked", default_document()["client"].value("numNoncesTracked", 8192));
}

void
Config::set_client_num_nonces_tracked(int count)
{
    document_["client"]["numNoncesTracked"] = count;
}

int
Config::client_max_clock_skew() const
{
    return document_["client"].value(
        "maxClockSkew", default_document()["client"].value("maxClockSkew", 60));
}

void
Config::set_client_max_clock_skew(int seconds)
{
    document_["client"]["maxClockSkew"] = seconds;
}

std::string
Config::client_comment_raw() const
{
    return document_["client"].value(
        "comment", default_document()["client"].value("comment", std::string()));
}

std::string
Config::client_comment() const
{
    const std::string raw = client_comment_raw();
    if (raw.empty())
        return raw;
    return resolve_callsign_placeholders(raw);
}

void
Config::set_client_comment(const std::string& comment)
{
    document_["client"]["comment"] = comment;
}

void
Config::clear_client_comment()
{
    document_["client"].erase("comment");
}

std::string
Config::client_id() const
{
    const nlohmann::json& client = document_["client"];
    if (!client.contains("clientId") || client["clientId"].is_null())
        return std::string();
    return client["clientId"].get<std::string>();
}

void
Config::set_client_id(const std::string& id)
{
    document_["client"]["clientId"] = id;
}

std::string
Config::client_key_pair() const
{
    const nlohmann::json& client = document_["client"];
    if (!client.contains("clientKeyPair") || client["clientKeyPair"].is_null())
        return std::string();
    return client["clientKeyPair"].get<std::string>();
}

void
Config::set_client_key_pair(const std::string& pem)
{
    document_["client"]["clientKeyPair"] = pem;
}

std::vector<std::string>
Config::client_subscribe() const
{
    const nlohmann::json& client = document_["client"];
    if (!client.contains("subscribe") || client["subscribe"].is_null())
        return {};
    return client["subscribe"].get<std::vector<std::string>>();
}

void
Config::set_client_subscribe(const std::vector<std::string>& callsigns)
{
    document_["client"]["subscribe"] = callsigns;
}

void
Config::clear_client_subscribe()
{
    document_["client"].erase("subscribe");
}

void
Config::save_subscribe(const std::string& path) const
{
    // Read the raw text so every comment and whitespace character is preserved.
    std::string text = read_file(path);
    bool modified = false;

    const nlohmann::json& client = document_["client"];
    if (!client.contains("subscribe") || client["subscribe"].is_null())
        return;

    const std::string key_name = "subscribe";
    const std::string replacement =
        "\"" + key_name + "\": " + client[key_name].dump();

    // Case 1: Replace "subscribe": null with the new value.
    const std::string null_pattern = "\"" + key_name + "\": null";
    std::string::size_type pos = text.find(null_pattern);
    if (pos != std::string::npos) {
        text.replace(pos, null_pattern.size(), replacement);
        modified = true;
    } else {
        // Case 2: "subscribe": null not found.  Look for the "client" parent
        // object in the raw text, then search within its scope for an existing
        // "subscribe": key to replace.
        const std::string parent_str = "\"client\":";
        std::string::size_type pk = text.find(parent_str);
        if (pk != std::string::npos) {
            pk += parent_str.size();
            pk = text.find_first_not_of(" \t\n\r", pk);
            if (pk != std::string::npos && text[pk] == '{') {
                // Find the matching '}' for the client object with full brace,
                // string, and escape-awareness.
                int depth = 1;
                bool in_str = false;
                bool esc = false;
                std::string::size_type close_brace = pk + 1;
                for (; close_brace < text.size() && depth > 0; ++close_brace) {
                    if (esc) { esc = false; continue; }
                    if (text[close_brace] == '\\') { esc = true; continue; }
                    if (text[close_brace] == '"') { in_str = !in_str; continue; }
                    if (in_str) continue;
                    if (text[close_brace] == '{') ++depth;
                    else if (text[close_brace] == '}') --depth;
                }
                // close_brace is one past the matching '}'
                const std::string::size_type close_brace_pos = close_brace - 1;

                // Look for the existing "subscribe": key within the client scope.
                const std::string inner = text.substr(pk + 1,
                                                       close_brace_pos - pk - 1);
                const std::string key_search = "\"" + key_name + "\":";
                std::string::size_type key_at = inner.find(key_search);
                if (key_at != std::string::npos) {
                    // Found existing key.  Find the end of its value, then
                    // replace from the key name through the value end.
                    std::string::size_type val_start =
                        key_at + key_search.size();
                    val_start = inner.find_first_not_of(" \t\n\r", val_start);
                    if (val_start != std::string::npos) {
                        std::string::size_type val_end = val_start;
                        if (inner.substr(val_start, 4) == "null") {
                            val_end = val_start + 4;
                        } else if (inner[val_start] == '[') {
                            // Array: track bracket depth with string and
                            // escape-awareness.
                            int arr_depth = 1;
                            bool arr_in_str = false;
                            bool arr_esc = false;
                            val_end = val_start + 1;
                            for (; val_end < inner.size() && arr_depth > 0;
                                 ++val_end) {
                                if (arr_esc) { arr_esc = false; continue; }
                                if (inner[val_end] == '\\')
                                    { arr_esc = true; continue; }
                                if (inner[val_end] == '"')
                                    { arr_in_str = !arr_in_str; continue; }
                                if (arr_in_str) continue;
                                if (inner[val_end] == '[') ++arr_depth;
                                else if (inner[val_end] == ']') --arr_depth;
                            }
                        }
                        if (val_end > val_start) {
                            // Replace the old "subscribe": <value> span
                            // with the new replacement text.  key_at and
                            // val_end are positions within `inner`, which is a
                            // substring of text starting at pk+1.
                            const std::string::size_type abs_start =
                                pk + 1 + key_at;
                            const std::string::size_type old_len =
                                val_end - key_at;
                            text.replace(abs_start, old_len, replacement);
                            modified = true;
                        }
                    }
                } else {
                    // Case 3: "subscribe" key not found at all in the client
                    // scope.  Insert before the closing brace with appropriate
                    // comma handling.
                    const std::string inner_trim =
                        text.substr(pk + 1, close_brace_pos - pk - 1);
                    const bool empty =
                        inner_trim.find_first_not_of(" \t\n\r")
                        == std::string::npos;
                    std::string insertion = "\n    " + replacement;
                    if (empty) {
                        insertion += "\n";
                    } else {
                        const auto last_nw =
                            inner_trim.find_last_not_of(" \t\n\r");
                        if (last_nw == std::string::npos
                            || inner_trim[last_nw] != ',')
                            insertion = "," + insertion;
                        insertion += "\n";
                    }
                    text.insert(close_brace_pos, insertion);
                    modified = true;
                }
            }
        }
    }

    if (modified)
        dqvn::Platform::instance().write_file_atomic(path, text);
}

std::string
Config::generate_id(const char* prefix)
{
    return std::string(prefix) + dqvn::random_alphanumeric(15);
}

void
Config::generate_node_identity(const std::string& path)
{
    // On first startup the node has no identity: generate a random
    // alphanumeric ID and an Ed25519 signing keypair, persist them to the
    // config file (preserving comments via save_identity()), and log what
    // was generated.  The caller must have initialized Log first.
    const std::string id = generate_id("n");
    Log::info() << "generated new node identity: " << id;
    const crypto::Ed25519KeyPair keypair = crypto::Ed25519KeyPair::generate();
    const std::string pem = keypair.private_key_pem();
    set_node_id(id);
    set_node_key_pair(pem);
    save_identity(path);
}

void
Config::generate_client_identity(const std::string& path)
{
    const std::string id = generate_id("c");
    Log::info() << "generated new client identity: " << id;
    const crypto::Ed25519KeyPair keypair = crypto::Ed25519KeyPair::generate();
    const std::string pem = keypair.private_key_pem();
    set_client_id(id);
    set_client_key_pair(pem);
    save_identity(path);
}

void
Config::save_identity(const std::string& path) const
{
    // Read the raw text so every comment and whitespace character is preserved.
    std::string text = read_file(path);
    bool modified = false;

    // For each identity field that is non-null, replace `"key": null` (the
    // default on-disk value) with the new JSON-encoded value.  The pattern is
    // exact and unique; the trailing comma after null stays in place because it
    // falls outside the matched string.  If the field already has a value on
    // disk (from a prior run), find() returns npos and we skip it.
    //
    // If `"key": null` is not found but the field has a value, the key may be
    // absent entirely (e.g. a hand-edited config that removed it).  In that
    // case find the parent object in the raw text and insert the field before
    // its closing brace.  A leading comma is added when the object already
    // contains fields.
    //
    // Parent map and key pair, accessed only after the contains() guard.
    auto safe_val = [&](const char* parent, const char* key) -> const nlohmann::json* {
        const nlohmann::json& m = document_.at(parent);
        if (m.contains(key) && !m[key].is_null())
            return &m[key];
        return nullptr;
    };

    struct Field { const char* key; const char* parent; const nlohmann::json* val; };
    const Field fields[] = {
        { "nodeId",       "node",   safe_val("node",   "nodeId") },
        { "nodeKeyPair",  "node",   safe_val("node",   "nodeKeyPair") },
        { "clientId",     "client", safe_val("client", "clientId") },
        { "clientKeyPair","client", safe_val("client", "clientKeyPair") },
    };

    for (const Field& f : fields) {
        if (!f.val)
            continue;
        const std::string pattern = std::string("\"") + f.key + "\": null";
        const std::string::size_type pos = text.find(pattern);
        if (pos != std::string::npos) {
            const std::string replacement =
                std::string("\"") + f.key + "\": " + f.val->dump();
            text.replace(pos, pattern.size(), replacement);
            modified = true;
            continue;
        }
        // Field not found as null in the raw text -- it may be absent
        // entirely.  Find the parent object's scope and check whether the
        // key already exists within it.  If it does, skip (no-op).  If it
        // does not, insert the field before the closing brace.
        //
        // The scope check uses the content between the parent's braces
        // rather than the global text.  This is more robust: a global
        // text.find("\"key\":") can miss the key when the JSONC format
        // separates the key name and colon with whitespace or newlines
        // (valid JSON), or when the key name appears in a different scope.
        const std::string parent_str = std::string("\"") + f.parent + "\":";
        std::string::size_type pk = text.find(parent_str);
        if (pk == std::string::npos)
            continue;
        pk += parent_str.size();
        pk = text.find_first_not_of(" \t\n\r", pk);
        if (pk == std::string::npos || text[pk] != '{')
            continue;

        // pk is at '{' -- find the matching '}' with brace/string awareness.
        int depth = 1;
        bool in_str = false;
        bool esc = false;
        std::string::size_type i = pk + 1;
        for (; i < text.size() && depth > 0; ++i) {
            if (esc) { esc = false; continue; }
            if (text[i] == '\\') { esc = true; continue; }
            if (text[i] == '"') { in_str = !in_str; continue; }
            if (in_str) continue;
            if (text[i] == '{') ++depth;
            else if (text[i] == '}') --depth;
        }
        // i is one past the matching '}'
        const std::string::size_type close_brace = i - 1;

        // Check whether the key already exists within this parent object's
        // scope.  Using the inner content (between braces) rather than a
        // global text search prevents duplicates from:
        //   - key:colon separated by whitespace or newlines
        //   - cross-scope false matches
        const std::string inner = text.substr(pk + 1, close_brace - pk - 1);
        const std::string scope_check = std::string("\"") + f.key + "\":";
        if (inner.find(scope_check) != std::string::npos)
            continue;

        // Key does not exist in the parent scope.  Insert before the closing
        // brace.  If the object is empty (only whitespace between braces),
        // no leading comma is needed.
        const bool empty = inner.find_first_not_of(" \t\n\r") == std::string::npos;

        std::string insertion = std::string("\n    \"") + f.key + "\": " + f.val->dump();
        if (empty) {
            insertion += "\n";
        } else {
            // If the last non-whitespace character is not a comma (JSONC
            // trailing comma), add one before the new field.
            const auto last_nw = inner.find_last_not_of(" \t\n\r");
            if (last_nw == std::string::npos || inner[last_nw] != ',')
                insertion = "," + insertion;
            insertion += "\n";
        }
        text.insert(close_brace, insertion);
        modified = true;
    }

    if (modified)
        dqvn::Platform::instance().write_file_atomic(path, text);
}

std::vector<Network>
Config::networks() const
{
    std::vector<Network> result;
    const nlohmann::json& arr = document_.value("networks", nlohmann::json::array());
    result.reserve(arr.size());
    for (const nlohmann::json& item : arr)
        result.push_back(Network::from_json(item));
    return result;
}

void
Config::set_networks(const std::vector<Network>& networks)
{
    nlohmann::json arr = nlohmann::json::array();
    for (const Network& n : networks)
        arr.push_back(n.to_json());
    document_["networks"] = arr;
}

std::optional<Network>
Config::network_by_name(const std::string& name) const
{
    for (const Network& n : networks()) {
        if (n.name == name)
            return n;
    }
    return std::nullopt;
}

nlohmann::json
IrcSettings::to_json() const
{
    nlohmann::json j;
    j["server"] = server;
    j["serverPort"] = server_port;
    j["channel"] = channel;
    if (!nick_node_prefix.empty())
        j["nickNodePrefix"] = nick_node_prefix;
    if (!nick_client_prefix.empty())
        j["nickClientPrefix"] = nick_client_prefix;
    return j;
}

IrcSettings
IrcSettings::from_json(const nlohmann::json& j)
{
    IrcSettings settings;
    settings.server = j.at("server").get<std::string>();
    // The default port comes from the default configured network in
    // config-default.jsonc, not from a hardcoded literal here.
    settings.server_port = j.value("serverPort", default_irc_server_port());
    settings.channel = j.at("channel").get<std::string>();
    settings.nick_node_prefix = j.value("nickNodePrefix", default_irc_nick_node_prefix());
    settings.nick_client_prefix = j.value("nickClientPrefix", default_irc_nick_client_prefix());
    if (settings.server.empty() || settings.channel.empty())
        throw std::invalid_argument("IrcSettings: \"server\" and \"channel\" must be non-empty");
    if (settings.server_port < 1 || settings.server_port > 65535)
        throw std::invalid_argument("IrcSettings: \"serverPort\" must be in 1-65535");
    return settings;
}

nlohmann::json
Network::to_json() const
{
    nlohmann::json j;
    j["name"] = name;
    j["defaultNodePort"] = default_node_port;
    j["peerDiscoveryDNS"] = peer_discovery_dns;
    j["fallbackSeeds"] = fallback_seeds;
    j["irc"] = irc.to_json();
    j["bucketSize_min"] = bucket_size_min;
    j["numBuckets"] = num_buckets;
    nlohmann::json profiles = nlohmann::json::array();
    for (const dqvn::HashProfile& profile : hash_profiles)
        profiles.push_back(hash_profile_to_json(profile));
    j["hashProfiles"] = profiles;
    return j;
}

Network
Network::from_json(const nlohmann::json& j)
{
    Network n;
    n.name = j.at("name").get<std::string>();
    n.default_node_port = j.at("defaultNodePort").get<int>();
    n.peer_discovery_dns = j.value("peerDiscoveryDNS", std::string());
    if (j.contains("fallbackSeeds") && !j["fallbackSeeds"].is_null())
        n.fallback_seeds = j["fallbackSeeds"].get<std::vector<std::string>>();
    if (j.contains("irc") && !j["irc"].is_null()) {
        n.irc = IrcSettings::from_json(j["irc"]);
    } else {
        // No IRC block: no peer-discovery settings, but the default port (from
        // the JSON) still applies if one is later configured.
        n.irc.server_port = default_irc_server_port();
    }
    // The default bucket size and count come from the default configured
    // network in config-default.jsonc, not from hardcoded literals here.
    n.bucket_size_min = j.value("bucketSize_min", default_network_int("bucketSize_min"));
    n.num_buckets = j.value("numBuckets", default_network_int("numBuckets"));
    if (j.contains("hashProfiles") && !j["hashProfiles"].is_null()) {
        for (const nlohmann::json& profile : j["hashProfiles"])
            n.hash_profiles.push_back(hash_profile_from_json(profile));
    }
    if (n.name.empty())
        throw std::invalid_argument("Network: \"name\" must be non-empty");
    if (n.default_node_port <= 0 || n.default_node_port > 65535)
        throw std::invalid_argument("Network: \"defaultNodePort\" must be a valid port number");
    if (n.bucket_size_min <= 0)
        throw std::invalid_argument("Network: \"bucketSize_min\" must be positive");
    if (n.num_buckets <= 0 || n.num_buckets % 2 == 0)
        throw std::invalid_argument(
            "Network: \"numBuckets\" must be a positive odd integer");
    return n;
}

void
Config::validate() const
{
    if (!document_.is_object())
        throw std::runtime_error("the configuration is not a JSON object");
    if (!document_.contains("network") || !document_["network"].is_string())
        throw std::runtime_error("\"network\" must be a string");
    if (!document_.contains("node") || !document_["node"].is_object())
        throw std::runtime_error("\"node\" must be an object");
    if (!document_.contains("client") || !document_["client"].is_object())
        throw std::runtime_error("\"client\" must be an object");
    if (!document_.contains("networks") || !document_["networks"].is_array())
        throw std::runtime_error("\"networks\" must be an array");

    const nlohmann::json& node = document_["node"];
    if (!node.contains("listenAddr") || !node["listenAddr"].is_string())
        throw std::runtime_error("\"node.listenAddr\" must be a string");
    if (node.contains("listenPort") && !node["listenPort"].is_number_integer())
        throw std::runtime_error("\"node.listenPort\" must be an integer");
    if (node.contains("advertiseAddr")) {
        if (!node["advertiseAddr"].is_array())
            throw std::runtime_error("\"node.advertiseAddr\" must be an array");
        for (const nlohmann::json& entry : node["advertiseAddr"]) {
            if (!entry.is_string())
                throw std::runtime_error(
                    "\"node.advertiseAddr\" entries must be strings");
        }
    }
    if (!node.contains("logDir") || !node["logDir"].is_string())
        throw std::runtime_error("\"node.logDir\" must be a string");

    // Node numeric range checks.  The merged document carries the defaults.  The checks below should only
    // fail on explicit user overrides.  Although the fields will be present in the usual case due to json
    // merge, it's possible that some fields may be erased by a json null value.  So guard as much as
    // possible.
    if (node.contains("tcpTimeout") &&
            (!node["tcpTimeout"].is_number_integer() || node["tcpTimeout"].get<int>() <= 0))
        throw std::runtime_error("\"node.tcpTimeout\" must be a positive number of seconds");
    if (node.contains("maxRetries") &&
            (!node["maxRetries"].is_number_integer() || node["maxRetries"].get<int>() < 0))
        throw std::runtime_error("\"node.maxRetries\" must be non-negative");
    if (node.contains("helloTimeout") &&
            (!node["helloTimeout"].is_number_integer() || node["helloTimeout"].get<int>() <= 0))
        throw std::runtime_error("\"node.helloTimeout\" must be a positive number of seconds");
    if (node.contains("idlePingInterval") &&
            (!node["idlePingInterval"].is_number_integer() || node["idlePingInterval"].get<int>() <= 0))
        throw std::runtime_error("\"node.idlePingInterval\" must be a positive number of seconds");
    if (node.contains("idlePingTimeout") &&
            (!node["idlePingTimeout"].is_number_integer() || node["idlePingTimeout"].get<int>() <= 0))
        throw std::runtime_error("\"node.idlePingTimeout\" must be a positive number of seconds");
    if (node.contains("pongTimeout") &&
            (!node["pongTimeout"].is_number_integer() || node["pongTimeout"].get<int>() <= 0))
        throw std::runtime_error("\"node.pongTimeout\" must be a positive number of seconds");
    if (node.contains("maxClockSkew") &&
            (!node["maxClockSkew"].is_number_integer() || node["maxClockSkew"].get<int>() < 0))
        throw std::runtime_error("\"node.maxClockSkew\" must be non-negative");
    if (node.contains("maxNodes") &&
            (!node["maxNodes"].is_number_integer() || node["maxNodes"].get<int>() <= 0))
        throw std::runtime_error("\"node.maxNodes\" must be positive");
    if (node.contains("maxClients") &&
            (!node["maxClients"].is_number_integer() || node["maxClients"].get<int>() <= 0))
        throw std::runtime_error("\"node.maxClients\" must be positive");
    if (node.contains("maxTtl") &&
            (!node["maxTtl"].is_number_integer() || node["maxTtl"].get<int>() < 0))
        throw std::runtime_error("\"node.maxTtl\" must be a non-negative integer");
    if (node.contains("numMessageIdsTracked") &&
            (!node["numMessageIdsTracked"].is_number_integer()
                || node["numMessageIdsTracked"].get<int>() < 0))
        throw std::runtime_error("\"node.numMessageIdsTracked\" must be a non-negative integer");
    if (node.contains("numNoncesTracked") &&
            (!node["numNoncesTracked"].is_number_integer()
                || node["numNoncesTracked"].get<int>() < 0))
        throw std::runtime_error("\"node.numNoncesTracked\" must be a non-negative integer");
    if (node.contains("closedNodeRetention") &&
            (!node["closedNodeRetention"].is_number_integer() || node["closedNodeRetention"].get<int>() < 0))
        throw std::runtime_error("\"node.closedNodeRetention\" must be non-negative");
    if (node.contains("writeQueueMaxBytes") &&
            (!node["writeQueueMaxBytes"].is_number_integer() || node["writeQueueMaxBytes"].get<int>() <= 0))
        throw std::runtime_error("\"node.writeQueueMaxBytes\" must be positive");
    if (node.contains("writeQueueMaxFrames") &&
            (!node["writeQueueMaxFrames"].is_number_integer() || node["writeQueueMaxFrames"].get<int>() <= 0))
        throw std::runtime_error("\"node.writeQueueMaxFrames\" must be positive");
    if (node.contains("peerDiscoveryInterval") &&
            (!node["peerDiscoveryInterval"].is_number_integer() || node["peerDiscoveryInterval"].get<int>() <= 0))
        throw std::runtime_error("\"node.peerDiscoveryInterval\" must be a positive number of seconds");
    if (node.contains("listenPort")) {
        if (!node["listenPort"].is_number_integer())
            throw std::runtime_error("\"node.listenPort\" must be in 1-65535");
        const int port = node["listenPort"].get<int>();
        if (port < 1 || port > 65535)
            throw std::runtime_error("\"node.listenPort\" must be in 1-65535");
    }

    const nlohmann::json& client = document_["client"];
    if (client.contains("assumePort") && !client["assumePort"].is_number_integer())
        throw std::runtime_error("\"client.assumePort\" must be an integer");

    // Client numeric range checks.  The merged document carries the defaults.  The checks below should only
    // fail on explicit user overrides.  Although the fields will be present in the usual case due to json
    // merge, it's possible that some fields may be erased by a json null value.  So guard as much as
    // possible.
    if (client.contains("tcpTimeout")
            && (!client["tcpTimeout"].is_number_integer()
                || client["tcpTimeout"].get<int>() <= 0))
        throw std::runtime_error("\"client.tcpTimeout\" must be a positive number of seconds");
    if (client.contains("maxRetries")
            && (!client["maxRetries"].is_number_integer() || client["maxRetries"].get<int>() < 0))
        throw std::runtime_error("\"client.maxRetries\" must be non-negative");
    if (client.contains("helloTimeout")
            && (!client["helloTimeout"].is_number_integer() || client["helloTimeout"].get<int>() <= 0))
        throw std::runtime_error("\"client.helloTimeout\" must be a positive number of seconds");
    if (client.contains("idlePingTimeout")
            && (!client["idlePingTimeout"].is_number_integer() || client["idlePingTimeout"].get<int>() <= 0))
        throw std::runtime_error("\"client.idlePingTimeout\" must be a positive number of seconds");
    if (client.contains("pongTimeout")
            && (!client["pongTimeout"].is_number_integer() || client["pongTimeout"].get<int>() <= 0))
        throw std::runtime_error("\"client.pongTimeout\" must be a positive number of seconds");
    if (client.contains("maxClockSkew")
            && (!client["maxClockSkew"].is_number_integer()
                || client["maxClockSkew"].get<int>() < 0))
        throw std::runtime_error("\"client.maxClockSkew\" must be non-negative");
    if (client.contains("peerDiscoveryInterval")
            && (!client["peerDiscoveryInterval"].is_number_integer()
                || client["peerDiscoveryInterval"].get<int>() <= 0))
        throw std::runtime_error("\"client.peerDiscoveryInterval\" must be a positive number of seconds");
    if (client.contains("initialTtlMultihop")
            && (!client["initialTtlMultihop"].is_number_integer()
                || client["initialTtlMultihop"].get<int>() < 0))
        throw std::runtime_error("\"client.initialTtlMultihop\" must be a non-negative integer");
    if (client.contains("numMessageIdsTracked")
            && (!client["numMessageIdsTracked"].is_number_integer()
                || client["numMessageIdsTracked"].get<int>() < 0))
        throw std::runtime_error("\"client.numMessageIdsTracked\" must be a non-negative integer");
    if (client.contains("numNoncesTracked")
            && (!client["numNoncesTracked"].is_number_integer()
                || client["numNoncesTracked"].get<int>() < 0))
        throw std::runtime_error("\"client.numNoncesTracked\" must be a non-negative integer");
    if (client.contains("writeQueueMaxBytes")
            && (!client["writeQueueMaxBytes"].is_number_integer()
                || client["writeQueueMaxBytes"].get<int>() <= 0))
        throw std::runtime_error("\"client.writeQueueMaxBytes\" must be positive");
    if (client.contains("writeQueueMaxFrames")
            && (!client["writeQueueMaxFrames"].is_number_integer()
                || client["writeQueueMaxFrames"].get<int>() <= 0))
        throw std::runtime_error("\"client.writeQueueMaxFrames\" must be positive");
    if (client.contains("assumePort")) {
        if (!client["assumePort"].is_number_integer())
            throw std::runtime_error("\"client.assumePort\" must be in 1-65535");
        const int port = client["assumePort"].get<int>();
        if (port < 1 || port > 65535)
            throw std::runtime_error("\"client.assumePort\" must be in 1-65535");
    }

    // If present and non-null, subscribe must be an array of strings.
    if (client.contains("subscribe") && !client["subscribe"].is_null()) {
        if (!client["subscribe"].is_array())
            throw std::runtime_error(
                "\"client.subscribe\" must be an array");
        for (const nlohmann::json& entry : client["subscribe"]) {
            if (!entry.is_string())
                throw std::runtime_error(
                    "\"client.subscribe\" entries must be strings");
        }
    }

    // Parse every network entry so a structurally bad entry fails here at load
    // time rather than later from a getter.
    (void)networks();
}

} // namespace dqvn::config
