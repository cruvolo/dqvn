// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Config.h"

#include "Util.h"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "CallsignPubKeyStore.h"
#include "DefaultConfig.h"
#include "Identity.h"
#include "Log.h"
#include "Platform.h"
#include "Subscription.h"

#include "crypto/Ed25519KeyPair.h"
#include "crypto/KeyPair.h"

using dqvn::Log;

namespace dqvn::config
{

namespace
{

// Filename of the configuration file, in the platform configuration directory.
const char kConfigFilename[] = "config.jsonc";

// A fresh signing keypair for a generated identity.  Ed25519 is the only
// identity algorithm (crypto::kIdentityAlgorithm), and it is the one the node
// and client loaders accept inside a private-key PEM, so generating anything
// else here would write a config the startup load refuses.  Returning the base
// class keeps the generation site free of the concrete type, so a future
// identity algorithm moves here and nowhere else (task 33).
std::unique_ptr<crypto::KeyPair>
generate_identity_keypair()
{
    return std::make_unique<crypto::Ed25519KeyPair>(
        crypto::Ed25519KeyPair::generate());
}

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

// Resolve a configured path setting that may carry the %%CONFIGDIR%%
// placeholder: replace the placeholder with the platform configuration
// directory and convert the result to the platform's preferred separator.  The
// shipped templates write the separator after the placeholder as '/', so the
// resolved path would be "C:\...\dqvn/logs" on Windows; on POSIX the conversion
// is a no-op.  A value with no placeholder is a literal path, returned
// unchanged.  Throws std::runtime_error if the platform cannot determine a
// configuration directory (see Config::resolve_placeholders()).
std::string
resolve_path_setting(const std::string& configured)
{
    if (configured.find("%%CONFIGDIR%%") == std::string::npos)
        return configured;
    return std::filesystem::path(Config::resolve_placeholders(configured))
        .make_preferred().string();
}

// ---------------------------------------------------------------------------
// Comment-aware JSONC text patching
//
// save_identity() and save_subscribe() cannot use a full save(): that dumps the
// merged document and strips every comment and the file's formatting.  So they
// edit the raw text in place, replacing only the one key they own.  The edits
// below are the replacement for an earlier literal-substring search over the
// raw text, which had three defects (bug #11):
//
//   - a commented-out example such as the shipped default's
//     `// e.g.: "subscribe": [ "W1AW", "W1AW/*" ]` is found before the real key,
//     so the edit landed inside a comment and the real key kept its old value;
//   - a literal search has no notion of scope, so a key of the same name in
//     another object could be matched, and a key spelled `"subscribe" :` (legal
//     JSON) was missed, producing a duplicate key;
//   - the brace scanners were not comment-aware (a `"` or `{` inside a comment
//     derailed them) and did not check that a matching brace was found, so an
//     unbalanced file underflowed a size_t offset.
//
// The fix keeps text-level editing (comments and formatting survive) but drives
// it from a small tokenizer that understands strings, escapes and both comment
// forms, so a match is a real key in a real object, never a lookalike inside a
// comment or a string.  Every failure to locate a key is reported rather than
// silently skipped.
// ---------------------------------------------------------------------------

// A position range in the source text, [begin, end).
struct Span
{
    std::size_t begin = 0;
    std::size_t end = 0;
};

// One member of a parsed JSON object: its key, the span of its value, and the
// span of the whole member (key through value).  An edit replaces the value span
// and so leaves the key's spelling, its spacing and the neighbours' commas
// untouched.
struct JsonMember
{
    std::string key;
    Span value;
    Span whole;
};

// A parsed JSON object: its members in file order and the span between its
// braces.  Parsing stops at the object's closing brace, so spans never extend
// past the object's own scope.
struct JsonObject
{
    Span inner;
    std::vector<JsonMember> members;

    // The member named `key`, or nullptr when the object has none.  A document
    // with duplicate keys parses as a single object holding both members in
    // order; JSONC forbids duplicates and the text editor rejects an edit that
    // would create one.
    const JsonMember* find(const std::string& key) const
    {
        for (const JsonMember& member : members) {
            if (member.key == key)
                return &member;
        }
        return nullptr;
    }
};

// The characters JSONC treats as whitespace between tokens.
inline bool
json_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

// Advance past whitespace and comments.  On end of input leaves `pos` at
// text.size().  An unterminated block comment is treated as running to the end
// of the text, which is what the JSONC parser does with it as well.
void
skip_space_and_comments(const std::string& text, std::size_t& pos)
{
    while (pos < text.size()) {
        if (json_space(text[pos])) {
            ++pos;
        } else if (text[pos] == '/' && pos + 1 < text.size()
                   && text[pos + 1] == '/') {
            pos += 2;
            while (pos < text.size() && text[pos] != '\n')
                ++pos;
        } else if (text[pos] == '/' && pos + 1 < text.size()
                   && text[pos + 1] == '*') {
            pos += 2;
            while (pos + 1 < text.size()
                   && !(text[pos] == '*' && text[pos + 1] == '/')) {
                ++pos;
            }
            pos = (pos + 1 < text.size()) ? pos + 2 : text.size();
        } else {
            break;
        }
    }
}

// Scan a JSON string starting at `pos`, which must be the opening quote.  On
// success leaves `pos` just past the closing quote and returns true.  A string
// may not contain a raw newline (JSON rule), so a newline before the closing
// quote means the text is malformed and the scan fails.
bool
scan_string(const std::string& text, std::size_t& pos)
{
    if (pos >= text.size() || text[pos] != '"')
        return false;
    ++pos;
    while (pos < text.size()) {
        const char c = text[pos];
        if (c == '\\') {
            // The escaped character is consumed whatever it is, so a quote or
            // backslash escape cannot end the string early.  A uXXXX escape is
            // not decoded: the editor only needs to find the end of the
            // string, and the parser has already validated the document.
            pos += 2;
            continue;
        }
        if (c == '"') {
            ++pos;
            return true;
        }
        if (c == '\n' || c == '\r')
            return false;
        ++pos;
    }
    return false;               // end of input inside a string
}

// Decode the JSON string literal occupying [begin, end) (quotes included) into
// its unescaped value.  The text has already parsed as JSON, so this only needs
// the escapes nlohmann::json accepts.  Throws std::runtime_error on malformed
// input, which the editor reports as "cannot locate" rather than crashing.
std::string
decode_json_string(const std::string& text, Span span)
{
    // Round-tripping through the JSON parser is the simplest correct decoder
    // and cannot disagree with how load() read the file.
    return nlohmann::json::parse(text.substr(span.begin, span.end - span.begin))
        .get<std::string>();
}

// Find the span of the JSON value starting at `pos`.  The value may be an
// object, an array, a string, or a scalar literal (null, true, false, number);
// nested objects and arrays are skipped as a whole, string- and
// comment-aware, so a `,` or `}` inside them does not end the outer scan.  On
// success leaves `pos` just past the value.  Returns an empty optional when the
// value runs off the end of the text or is malformed.
std::optional<Span>
scan_value(const std::string& text, std::size_t pos)
{
    skip_space_and_comments(text, pos);
    if (pos >= text.size())
        return std::nullopt;
    const std::size_t begin = pos;

    const char first = text[pos];
    if (first == '{' || first == '[') {
        // Track both bracket kinds with their own counters: a `]` only closes
        // an array and a `}` only closes an object, so the scan cannot be
        // confused by mismatched nesting.
        int brace = 0;
        int bracket = 0;
        while (pos < text.size()) {
            const char c = text[pos];
            if (c == '/' && pos + 1 < text.size()
                && (text[pos + 1] == '/' || text[pos + 1] == '*')) {
                skip_space_and_comments(text, pos);
                continue;
            }
            if (c == '"') {
                if (!scan_string(text, pos))
                    return std::nullopt;
                continue;
            }
            if (c == '{') {
                ++brace;
            } else if (c == '}') {
                --brace;
                if (brace == 0 && bracket == 0) {
                    ++pos;
                    return Span{begin, pos};
                }
                if (brace < 0)
                    return std::nullopt;
            } else if (c == '[') {
                ++bracket;
            } else if (c == ']') {
                --bracket;
                if (bracket == 0 && brace == 0) {
                    ++pos;
                    return Span{begin, pos};
                }
                if (bracket < 0)
                    return std::nullopt;
            }
            ++pos;
        }
        return std::nullopt;    // unbalanced
    }

    if (first == '"') {
        if (!scan_string(text, pos))
            return std::nullopt;
        return Span{begin, pos};
    }

    // A bare literal: null, true, false, or a number.  Read to the next
    // structural or whitespace character; the parser has already validated it,
    // so only the extent matters here.
    while (pos < text.size() && !json_space(text[pos]) && text[pos] != ','
           && text[pos] != '}' && text[pos] != ']') {
        ++pos;
    }
    if (pos == begin)
        return std::nullopt;
    return Span{begin, pos};
}

// Parse the object whose opening brace is at text[pos].  Members are collected
// in file order with their key and value spans.  Returns an empty optional on
// malformed or unbalanced input.  On success leaves `pos` just past the closing
// brace.
std::optional<JsonObject>
parse_object(const std::string& text, std::size_t pos)
{
    skip_space_and_comments(text, pos);
    if (pos >= text.size() || text[pos] != '{')
        return std::nullopt;

    const std::size_t open = pos;
    ++pos;
    JsonObject object;

    for (;;) {
        skip_space_and_comments(text, pos);
        if (pos >= text.size())
            return std::nullopt;            // unbalanced: no closing brace
        if (text[pos] == '}') {
            object.inner = Span{open + 1, pos};
            ++pos;
            return object;
        }
        if (text[pos] != '"')
            return std::nullopt;            // expected a member key

        const std::size_t key_begin = pos;
        if (!scan_string(text, pos))
            return std::nullopt;
        JsonMember member;
        member.key = decode_json_string(text, Span{key_begin, pos});

        skip_space_and_comments(text, pos);
        if (pos >= text.size() || text[pos] != ':')
            return std::nullopt;
        ++pos;

        const std::optional<Span> value = scan_value(text, pos);
        if (!value)
            return std::nullopt;
        pos = value->end;
        member.value = *value;
        member.whole = Span{key_begin, value->end};
        object.members.push_back(std::move(member));

        // A comma separates members; a trailing comma before the closing brace
        // is legal JSONC and is handled by the next loop iteration seeing `}`.
        skip_space_and_comments(text, pos);
        if (pos < text.size() && text[pos] == ',')
            ++pos;
    }
}

// Locate the top-level member named `key` in the raw JSONC text.  The scan is
// comment- and string-aware, so a `"key":` inside a comment or a string value
// is never matched.  Returns false when the text does not parse as an object or
// the key is absent.  `member` is set only on success.
bool
find_top_level_member(const std::string& text, const std::string& key,
                      JsonMember& member)
{
    std::size_t pos = 0;
    const std::optional<JsonObject> root = parse_object(text, pos);
    if (!root)
        return false;
    const JsonMember* found = root->find(key);
    if (!found)
        return false;
    member = *found;
    return true;
}

// Locate the object member named `key` within the top-level object `parent`.
// Returns false when the parent object, or the key inside it, cannot be found.
bool
find_member_in_parent(const std::string& text, const std::string& parent,
                      const std::string& key, JsonMember& member)
{
    std::size_t pos = 0;
    const std::optional<JsonObject> root = parse_object(text, pos);
    if (!root)
        return false;
    const JsonMember* parent_member = root->find(parent);
    if (!parent_member)
        return false;
    const std::optional<JsonObject> parent_object =
        parse_object(text, parent_member->value.begin);
    if (!parent_object)
        return false;
    const JsonMember* found = parent_object->find(key);
    if (!found)
        return false;
    member = *found;
    return true;
}

// True when the raw text parses as a JSON object and its top-level member
// `parent` is an object as well: the shape the text patchers need to edit a key
// in place.  A file written by hand without the parent object (or whose parent
// is not an object) cannot be patched textually without inventing structure, so
// the callers fall back to a full save() and say so in the log.
bool
parent_object_is_patchable(const std::string& text, const std::string& parent)
{
    JsonMember member;
    if (!find_top_level_member(text, parent, member))
        return false;
    return parse_object(text, member.value.begin).has_value();
}

// The leading indentation of the line the key starts on: "    " in
// "    \"subscribe\": null".  Used to line an inserted member up with the
// object's existing members.  Empty when the key does not start its line (it
// shares a line with an earlier member), so the caller keeps its default indent.
std::string
line_indent(const std::string& text, std::size_t key_begin)
{
    std::size_t line_start = key_begin;
    while (line_start > 0 && text[line_start - 1] != '\n')
        --line_start;
    std::size_t indent = line_start;
    while (indent < key_begin && json_space(text[indent]))
        ++indent;
    if (indent != key_begin)
        return std::string();
    return text.substr(line_start, key_begin - line_start);
}

// One numeric range check from Config::validate(): when `key` is present in
// `object` its value must be an integer at least `minimum`, and the check
// reports `<dotted_name> <requirement>` when it is not.  A key that is absent
// (erased by a null override, say) is left alone; its getter then reads the
// default.  The value is read as int64_t so a byte budget larger than an int
// can be validated.  Throws std::runtime_error on a violation.
void
require_integer_at_least(const nlohmann::json& object, const char* key,
                         int64_t minimum, const char* dotted_name,
                         const char* requirement)
{
    const auto it = object.find(key);
    if (it == object.end())
        return;
    if (!it->is_number_integer() || it->get<int64_t>() < minimum) {
        throw std::runtime_error(
            std::string("\"") + dotted_name + "\" " + requirement);
    }
}

// One client record-directory check from Config::validate(): the key must be a
// string naming a usable directory.  An empty or all-whitespace path, or one
// carrying an embedded NUL, cannot be opened as a directory and would either
// fail later or land in the working directory, so both are refused.  Throws
// std::runtime_error on a violation, naming the dotted key.
void
require_usable_directory(const nlohmann::json& object, const char* key,
                         const char* dotted_name)
{
    if (!object.contains(key) || !object[key].is_string())
        throw std::runtime_error(std::string("\"") + dotted_name + "\" must be a string");
    const std::string value = object[key].get<std::string>();
    if (value.find('\0') != std::string::npos)
        throw std::runtime_error(std::string("\"") + dotted_name
                                 + "\" must be a usable directory path (contains NUL)");
    if (value.find_first_not_of(" \t\r\n") == std::string::npos)
        throw std::runtime_error(std::string("\"") + dotted_name
                                 + "\" must be a non-empty directory path");
}

// True when [begin, end) holds only whitespace and comments: the object has no
// members there.
bool
region_is_empty(const std::string& text, Span span)
{
    std::size_t pos = span.begin;
    skip_space_and_comments(text, pos);
    return pos >= span.end;
}

// Encode a value for insertion into the raw JSONC text.  Non-ASCII characters
// are escaped so the file stays pure ASCII: the private key PEMs and the
// subscription patterns are ASCII in practice, but a UTF-8 comment or callsign
// reaching here must not turn the text's byte-vs-character offsets ambiguous.
// nlohmann's parser reads \uXXXX back to the same characters on load.
std::string
encode_for_patching(const nlohmann::json& value)
{
    return value.dump(-1, ' ', true);
}

// Replace the value span of `member` in `text` with `encoded_value`, keeping the
// key, its spacing and the surrounding formatting intact.  The key's own text is
// copied verbatim, so a key written `"subscribe" : null` keeps its spacing.
void
replace_value(std::string& text, const JsonMember& member,
              const std::string& encoded_value)
{
    text.replace(member.value.begin, member.value.end - member.value.begin,
                 encoded_value);
}

// Insert a new member into the object whose inner span is `inner`, after its
// last member (or as the only member when the object is empty).  The insertion
// matches the surrounding style:
//
//   - the comma goes after the previous member's value when that member has no
//     trailing comma yet; a trailing comma already in the text is reused, so a
//     second one is never added;
//   - a multi-line object gets the new member on its own line, indented like
//     its existing members; a one-line object stays on one line.
//
// Returns the text with the member inserted.  An object whose members cannot be
// walked leaves the text unchanged; the caller reports that as a failure.
std::string
insert_member(const std::string& text, Span inner, const std::string& key,
              const std::string& encoded_value)
{
    const std::string member_text = "\"" + key + "\": " + encoded_value;

    // A multi-line object is one whose content spans a newline.  New members
    // are indented like the existing ones; an empty multi-line object uses four
    // spaces, matching config-default.jsonc's style.
    const bool multiline = text.find('\n', inner.begin) != std::string::npos
        && text.find('\n', inner.begin) < inner.end;

    if (region_is_empty(text, inner)) {
        if (multiline)
            return text.substr(0, inner.begin) + "\n    " + member_text
                + text.substr(inner.begin);
        return text.substr(0, inner.begin) + member_text + text.substr(inner.end);
    }

    // Walk the members to find the last one and the comma state after it.  The
    // walk mirrors parse_object(); the document has already parsed as JSON.
    std::size_t pos = inner.begin;
    skip_space_and_comments(text, pos);
    std::string indent = "    ";
    {
        const std::string candidate = line_indent(text, pos);
        if (!candidate.empty())
            indent = candidate;
    }

    JsonMember last;
    bool have_last = false;
    bool trailing_comma = false;
    std::size_t comma_at = 0;   // position of the comma after the last member
    while (pos < inner.end) {
        const std::size_t key_begin = pos;
        if (text[pos] != '"' || !scan_string(text, pos))
            break;
        skip_space_and_comments(text, pos);
        if (pos >= inner.end || text[pos] != ':')
            break;
        ++pos;
        const std::optional<Span> value = scan_value(text, pos);
        if (!value)
            break;
        last.value = *value;
        last.whole = Span{key_begin, value->end};
        have_last = true;
        // Record where the separator comma sits, not "one past the value": a
        // comment or whitespace between the value and the comma is legal, so the
        // comma's own position has to be tracked as the scan finds it.
        pos = value->end;
        skip_space_and_comments(text, pos);
        comma_at = pos;
        trailing_comma = false;
        if (pos < inner.end && text[pos] == ',') {
            trailing_comma = true;
            ++pos;
            skip_space_and_comments(text, pos);
        }
    }

    if (!have_last)
        return text;            // nothing to anchor to; caller reports it

    // Insert right after the last member's separator.  When a trailing comma is
    // already present the new member follows it; otherwise the comma is added
    // first.  Either way the rest of the object -- comments after the last
    // member, the closing brace's indentation -- follows the insertion unchanged.
    const std::string separator = trailing_comma ? " " : (multiline ? ",\n" + indent : ", ");
    const std::size_t at = trailing_comma ? comma_at + 1 : last.whole.end;
    return text.substr(0, at) + separator + member_text + text.substr(at);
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
    return resolve_path_setting(document_["node"].value(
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
Config::node_lru_id_cache_size() const
{
    return document_["node"].value(
        "lruIdCacheSize", default_document()["node"].value("lruIdCacheSize", 128));
}

void
Config::set_node_lru_id_cache_size(int count)
{
    document_["node"]["lruIdCacheSize"] = count;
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
Config::node_max_json_depth() const
{
    return document_["node"].value(
        "maxJsonDepth", default_document()["node"].value("maxJsonDepth", 64));
}

void
Config::set_node_max_json_depth(int depth)
{
    document_["node"]["maxJsonDepth"] = depth;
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
Config::node_submissions_dir() const
{
    // The "%%CONFIGDIR%%/submissions" default lives in config-default.jsonc,
    // not here.
    return resolve_path_setting(document_["node"].value(
        "submissionsDir",
        default_document()["node"].value("submissionsDir", std::string())));
}

void
Config::set_node_submissions_dir(const std::string& dir)
{
    document_["node"]["submissionsDir"] = dir;
}

std::string
Config::node_qsl_state_dir() const
{
    // The "%%CONFIGDIR%%/qsl-state" default lives in config-default.jsonc,
    // not here.
    return resolve_path_setting(document_["node"].value(
        "qslStateDir",
        default_document()["node"].value("qslStateDir", std::string())));
}

void
Config::set_node_qsl_state_dir(const std::string& dir)
{
    document_["node"]["qslStateDir"] = dir;
}

std::string
Config::node_qsls_dir() const
{
    // The "%%CONFIGDIR%%/qsls" default lives in config-default.jsonc, not here.
    return resolve_path_setting(document_["node"].value(
        "qslsDir",
        default_document()["node"].value("qslsDir", std::string())));
}

void
Config::set_node_qsls_dir(const std::string& dir)
{
    document_["node"]["qslsDir"] = dir;
}

int
Config::node_max_qsl_signatures() const
{
    return document_["node"].value(
        "maxQslSignatures",
        default_document()["node"].value("maxQslSignatures", 256));
}

void
Config::set_node_max_qsl_signatures(int signatures)
{
    document_["node"]["maxQslSignatures"] = signatures;
}

int
Config::node_tree_cache_mib() const
{
    return document_["node"].value(
        "treeCacheMiB", default_document()["node"].value("treeCacheMiB", 8));
}

void
Config::set_node_tree_cache_mib(int mib)
{
    document_["node"]["treeCacheMiB"] = mib;
}

int
Config::node_bucket_index_cache_mib() const
{
    return document_["node"].value(
        "bucketIndexCacheMiB",
        default_document()["node"].value("bucketIndexCacheMiB", 64));
}

void
Config::set_node_bucket_index_cache_mib(int mib)
{
    document_["node"]["bucketIndexCacheMiB"] = mib;
}

int
Config::node_max_entries_per_bucket() const
{
    return document_["node"].value(
        "maxEntriesPerBucket",
        default_document()["node"].value("maxEntriesPerBucket", 1000000));
}

void
Config::set_node_max_entries_per_bucket(int entries)
{
    document_["node"]["maxEntriesPerBucket"] = entries;
}

int
Config::node_compaction_threshold() const
{
    return document_["node"].value(
        "compactionThreshold",
        default_document()["node"].value("compactionThreshold", 20));
}

void
Config::set_node_compaction_threshold(int percent)
{
    document_["node"]["compactionThreshold"] = percent;
}

int64_t
Config::node_max_bucket_bytes() const
{
    // int64_t: the value is a file size, and a bucket can be past 2 GiB.
    return document_["node"].value(
        "maxBucketBytes", default_document()["node"].value("maxBucketBytes",
                                                           int64_t(67108864)));
}

void
Config::set_node_max_bucket_bytes(int64_t bytes)
{
    document_["node"]["maxBucketBytes"] = bytes;
}

int
Config::node_checkpoint_journal_mib() const
{
    return document_["node"].value(
        "checkpointJournalMiB",
        default_document()["node"].value("checkpointJournalMiB", 4));
}

void
Config::set_node_checkpoint_journal_mib(int mib)
{
    document_["node"]["checkpointJournalMiB"] = mib;
}

int
Config::node_checkpoint_interval_sec() const
{
    return document_["node"].value(
        "checkpointIntervalSec",
        default_document()["node"].value("checkpointIntervalSec", 300));
}

void
Config::set_node_checkpoint_interval_sec(int seconds)
{
    document_["node"]["checkpointIntervalSec"] = seconds;
}

int
Config::node_store_min_free_mib() const
{
    return document_["node"].value(
        "storeMinFreeMiB",
        default_document()["node"].value("storeMinFreeMiB", 128));
}

void
Config::set_node_store_min_free_mib(int mib)
{
    document_["node"]["storeMinFreeMiB"] = mib;
}

int
Config::node_store_max_mib() const
{
    return document_["node"].value(
        "storeMaxMiB",
        default_document()["node"].value("storeMaxMiB", 10240));
}

void
Config::set_node_store_max_mib(int mib)
{
    document_["node"]["storeMaxMiB"] = mib;
}

int
Config::node_sync_interval() const
{
    return document_["node"].value(
        "syncInterval", default_document()["node"].value("syncInterval", 300));
}

void
Config::set_node_sync_interval(int seconds)
{
    document_["node"]["syncInterval"] = seconds;
}

int
Config::node_sync_max_records() const
{
    return document_["node"].value(
        "syncMaxRecords", default_document()["node"].value("syncMaxRecords", 250));
}

void
Config::set_node_sync_max_records(int records)
{
    document_["node"]["syncMaxRecords"] = records;
}

int64_t
Config::node_sync_max_bytes() const
{
    // int64_t: the protocol's maxBytes field is a 32-bit unsigned count, which
    // an int cannot hold in full.
    return document_["node"].value(
        "syncMaxBytes", default_document()["node"].value("syncMaxBytes", int64_t(972800)));
}

void
Config::set_node_sync_max_bytes(int64_t bytes)
{
    document_["node"]["syncMaxBytes"] = bytes;
}

int
Config::node_sync_max_buckets() const
{
    return document_["node"].value(
        "syncMaxBuckets", default_document()["node"].value("syncMaxBuckets", 8192));
}

void
Config::set_node_sync_max_buckets(int buckets)
{
    document_["node"]["syncMaxBuckets"] = buckets;
}

int
Config::node_quiesce_timeout_sec() const
{
    return document_["node"].value(
        "quiesceTimeoutSec",
        default_document()["node"].value("quiesceTimeoutSec", 600));
}

void
Config::set_node_quiesce_timeout_sec(int seconds)
{
    document_["node"]["quiesceTimeoutSec"] = seconds;
}

int
Config::node_callsign_pub_key_cache_size() const
{
    // The default lives in config-default.jsonc, not here; the fallback is the
    // store's own default, so a configuration that omits the key and one that
    // names it agree (CallsignPubKeyStore::kDefaultCapacity).
    return document_["node"].value(
        "callsignPubKeyCacheSize",
        default_document()["node"].value(
            "callsignPubKeyCacheSize",
            static_cast<int>(CallsignPubKeyStore::kDefaultCapacity)));
}

void
Config::set_node_callsign_pub_key_cache_size(int count)
{
    document_["node"]["callsignPubKeyCacheSize"] = count;
}

int
Config::node_pending_message_max() const
{
    return document_["node"].value(
        "pendingMessageMax",
        default_document()["node"].value("pendingMessageMax", 256));
}

void
Config::set_node_pending_message_max(int messages)
{
    document_["node"]["pendingMessageMax"] = messages;
}

int
Config::node_pending_message_timeout_sec() const
{
    return document_["node"].value(
        "pendingMessageTimeoutSec",
        default_document()["node"].value("pendingMessageTimeoutSec", 30));
}

void
Config::set_node_pending_message_timeout_sec(int seconds)
{
    document_["node"]["pendingMessageTimeoutSec"] = seconds;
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
Config::client_lru_id_cache_size() const
{
    return document_["client"].value(
        "lruIdCacheSize",
        default_document()["client"].value("lruIdCacheSize", 128));
}

void
Config::set_client_lru_id_cache_size(int count)
{
    document_["client"]["lruIdCacheSize"] = count;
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

int
Config::client_max_json_depth() const
{
    return document_["client"].value(
        "maxJsonDepth", default_document()["client"].value("maxJsonDepth", 64));
}

void
Config::set_client_max_json_depth(int depth)
{
    document_["client"]["maxJsonDepth"] = depth;
}

std::string
Config::client_callsign_key_dir() const
{
    // The "%%CONFIGDIR%%/callsignKeys" default lives in config-default.jsonc,
    // not here.
    return resolve_path_setting(document_["client"].value(
        "callsignKeyDir",
        default_document()["client"].value("callsignKeyDir", std::string())));
}

void
Config::set_client_callsign_key_dir(const std::string& dir)
{
    document_["client"]["callsignKeyDir"] = dir;
}

std::string
Config::client_qsos_dir() const
{
    // The "%%CONFIGDIR%%/client/qsos" default lives in config-default.jsonc,
    // not here.
    return resolve_path_setting(document_["client"].value(
        "qsosDir",
        default_document()["client"].value("qsosDir", std::string())));
}

void
Config::set_client_qsos_dir(const std::string& dir)
{
    document_["client"]["qsosDir"] = dir;
}

std::string
Config::client_qsls_dir() const
{
    // The "%%CONFIGDIR%%/client/qsls" default lives in config-default.jsonc,
    // not here.
    return resolve_path_setting(document_["client"].value(
        "qslsDir",
        default_document()["client"].value("qslsDir", std::string())));
}

void
Config::set_client_qsls_dir(const std::string& dir)
{
    document_["client"]["qslsDir"] = dir;
}

int
Config::client_qsl_cursor_skew_sec() const
{
    return document_["client"].value(
        "qslCursorSkewSec",
        default_document()["client"].value("qslCursorSkewSec", 86400));
}

void
Config::set_client_qsl_cursor_skew_sec(int seconds)
{
    document_["client"]["qslCursorSkewSec"] = seconds;
}

int
Config::client_catchup_timeout_sec() const
{
    return document_["client"].value(
        "catchupTimeoutSec",
        default_document()["client"].value("catchupTimeoutSec", 30));
}

void
Config::set_client_catchup_timeout_sec(int seconds)
{
    document_["client"]["catchupTimeoutSec"] = seconds;
}

int
Config::client_catchup_idle_timeout_sec() const
{
    return document_["client"].value(
        "catchupIdleTimeoutSec",
        default_document()["client"].value("catchupIdleTimeoutSec", 2));
}

void
Config::set_client_catchup_idle_timeout_sec(int seconds)
{
    document_["client"]["catchupIdleTimeoutSec"] = seconds;
}

int
Config::client_submit_ack_timeout() const
{
    return document_["client"].value(
        "submitAckTimeout",
        default_document()["client"].value("submitAckTimeout", 25));
}

void
Config::set_client_submit_ack_timeout(int seconds)
{
    document_["client"]["submitAckTimeout"] = seconds;
}

int
Config::client_pending_message_max() const
{
    return document_["client"].value(
        "pendingMessageMax",
        default_document()["client"].value("pendingMessageMax", 256));
}

void
Config::set_client_pending_message_max(int messages)
{
    document_["client"]["pendingMessageMax"] = messages;
}

int
Config::client_pending_message_timeout_sec() const
{
    return document_["client"].value(
        "pendingMessageTimeoutSec",
        default_document()["client"].value("pendingMessageTimeoutSec", 30));
}

void
Config::set_client_pending_message_timeout_sec(int seconds)
{
    document_["client"]["pendingMessageTimeoutSec"] = seconds;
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
    // The merged document carries the default's "subscribe": null, so a null or
    // absent value here means nothing was set through set_client_subscribe()
    // and there is nothing to write.
    const nlohmann::json& client = document_["client"];
    if (!client.contains("subscribe") || client["subscribe"].is_null())
        return;

    const std::string key_name = "subscribe";
    const std::string encoded_value = encode_for_patching(client[key_name]);

    // Read the raw text so every comment and whitespace character is preserved.
    const std::string text = read_file(path);

    // A configuration whose "client" object cannot be patched textually -- one
    // written by hand without that object, or with it spelled as something
    // other than an object -- falls back to a full save().  That loses the
    // comments but records the subscription, which is the part that matters;
    // the earlier literal-search code instead wrote nothing and said nothing.
    // It is deliberately quiet: the client calls this after Log::init() has
    // pointed the console sink at stdout, where the command's JSON result goes,
    // and the configuration is a generated one whose comments carry no content.
    if (!parent_object_is_patchable(text, "client")) {
        save(path);
        return;
    }

    // Edit the key inside the "client" object's own scope.  The scanner skips
    // comments and strings, so the shipped default's commented-out example
    // (`// e.g.: "subscribe": [ "W1AW", "W1AW/*" ]`) can no longer be mistaken
    // for the key -- the defect in bug #11 -- and a key spelled
    // `"subscribe" : null` is still found.
    std::string edited = text;
    JsonMember member;
    if (find_member_in_parent(edited, "client", key_name, member)) {
        // A member whose value is null was written as a placeholder; replacing
        // it leaves the key and its spacing in place.  Any other value --
        // including a stale one from an earlier run -- is replaced the same way.
        replace_value(edited, member, encoded_value);
    } else {
        // The "client" object is present but the key is not: a hand-edited file
        // may have removed it.  Insert it rather than dropping the value.
        JsonMember parent;
        const bool have_parent = find_top_level_member(edited, "client", parent);
        const std::optional<JsonObject> parent_object = have_parent
            ? parse_object(edited, parent.value.begin) : std::nullopt;
        if (!parent_object)
            throw std::runtime_error("Config: cannot save " + key_name + " to "
                                     + path + ": cannot locate the end of the "
                                             "\"client\" object");
        edited = insert_member(edited, parent_object->inner, key_name, encoded_value);
    }

    // Reject an edit that would leave a duplicate key: JSONC forbids it and the
    // configuration parser would keep only the last occurrence.  The edited text
    // must still parse and must now hold the value the setter set.  Nothing is
    // written in that case, so the file the operator has stays intact.
    nlohmann::json check;
    try {
        check = parse_jsonc(edited);
    } catch (const nlohmann::json::exception& e) {
        throw std::runtime_error("Config: cannot save " + key_name + " to " + path
                                 + ": the edit produced invalid JSON: " + e.what());
    }
    if (!check.contains("client") || !check["client"].is_object()
        || !check["client"].contains(key_name)
        || check["client"][key_name] != client[key_name]) {
        throw std::runtime_error("Config: cannot save " + key_name + " to " + path
                                 + ": the edit did not reach the key in the "
                                   "\"client\" object");
    }

    dqvn::Platform::instance().write_file_atomic(path, edited);
}

void
Config::generate_node_identity(const std::string& path)
{
    // On first startup the node has no identity: generate a fresh node id
    // ("N_" followed by random alphanumerics) and an Ed25519 signing keypair,
    // persist them to the config file (preserving comments via
    // save_identity()), and log what was generated.  The id is namespaced by
    // component kind so a client can never claim it (see Identity.h).  The
    // caller must have initialized Log first.
    const std::string id = dqvn::generate_node_id();
    Log::info() << "generated new node identity: " << id;
    const std::unique_ptr<crypto::KeyPair> keypair = generate_identity_keypair();
    const std::string pem = keypair->private_key_pem();
    set_node_id(id);
    set_node_key_pair(pem);
    save_identity(path);
}

void
Config::generate_client_identity(const std::string& path)
{
    // A fresh client id ("C_" followed by random alphanumerics), namespaced so
    // a node can never claim it (see Identity.h).
    const std::string id = dqvn::generate_client_id();
    Log::info() << "generated new client identity: " << id;
    const std::unique_ptr<crypto::KeyPair> keypair = generate_identity_keypair();
    const std::string pem = keypair->private_key_pem();
    set_client_id(id);
    set_client_key_pair(pem);
    save_identity(path);
}

void
Config::save_identity(const std::string& path) const
{
    // Each of the four identity fields is edited inside its own parent object's
    // scope.  The scanner skips comments and strings, so a commented-out
    // example or a mention of the key inside another string is never matched
    // (bug #11's defect), and the key's value span is taken from the actual
    // object rather than a fixed "key": null spelling.  A key that is absent
    // from the raw text -- a hand-edited config, or a minimal one written by an
    // operator -- is inserted into its parent object instead of being dropped
    // silently.  That silent drop was bug #11's second defect: the node minted a
    // new Ed25519 identity on every start because nothing was written and
    // nothing was reported.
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

    // Read the raw text so every comment and whitespace character is preserved.
    std::string edited = read_file(path);
    bool modified = false;
    bool needs_fallback = false;

    for (const Field& f : fields) {
        if (!f.val)
            continue;           // still null in the document: nothing to save

        const std::string key_name = f.key;
        const std::string parent_name = f.parent;
        const std::string encoded_value = encode_for_patching(*f.val);

        JsonMember member;
        if (find_member_in_parent(edited, parent_name, key_name, member)) {
            // The key is present in its parent object: replace its value,
            // leaving the key's spelling and spacing untouched.  A prior run's
            // value is replaced the same way as the default's null.
            replace_value(edited, member, encoded_value);
            modified = true;
            continue;
        }

        // The key is absent from its parent object.  Insert it, so the identity
        // is actually persisted: skipping it silently is what minted a new node
        // identity on every start.  A configuration with no such parent object
        // cannot be patched textually without inventing structure, so it falls
        // back to a full save() below.
        if (!parent_object_is_patchable(edited, parent_name)) {
            needs_fallback = true;
            break;
        }
        JsonMember parent;
        const bool have_parent = find_top_level_member(edited, parent_name, parent);
        const std::optional<JsonObject> parent_object = have_parent
            ? parse_object(edited, parent.value.begin) : std::nullopt;
        if (!parent_object) {
            needs_fallback = true;
            break;
        }
        edited = insert_member(edited, parent_object->inner, key_name, encoded_value);
        modified = true;
    }

    // A configuration without the parent object (a hand-written minimal file)
    // gets a full save(): the comments are lost, but the identity -- the part a
    // peer's TOFU record depends on -- is persisted and stays stable across
    // restarts.  The earlier literal-search code wrote nothing here and reported
    // nothing, so the node minted a new identity on every start (bug #11).
    // Deliberately quiet: the client calls this after Log::init() has pointed
    // the console sink at stdout, where the command's JSON result goes.
    if (needs_fallback) {
        save(path);
        return;
    }

    if (!modified)
        return;                 // every field already present on disk

    // The edits are textual, so verify they produced the document the setters
    // asked for before replacing the operator's file.  A mismatch means an edit
    // landed in the wrong place (a duplicate key or a missed scope); replacing
    // the file with that would corrupt the identities it holds.
    nlohmann::json check;
    try {
        check = parse_jsonc(edited);
    } catch (const nlohmann::json::exception& e) {
        throw std::runtime_error("Config: cannot save identity to " + path
                                 + ": the edit produced invalid JSON: " + e.what());
    }
    for (const Field& f : fields) {
        if (!f.val)
            continue;
        if (!check.contains(f.parent) || !check[f.parent].is_object()
            || !check[f.parent].contains(f.key)
            || check[f.parent][f.key] != *f.val) {
            throw std::runtime_error(
                "Config: cannot save " + std::string(f.key) + " to " + path
                + ": the edit did not reach the key in the \""
                + f.parent + "\" object");
        }
    }

    dqvn::Platform::instance().write_file_atomic(path, edited);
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
    j["tls"] = dqvn::irc_tls_mode_to_string(tls);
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
    if (j.contains("tls")) {
        // Only the two modes implemented by the IRC client are valid: "off"
        // and "noauth".  Anything else (including a boolean or null) is an
        // invalid configuration.
        if (!j["tls"].is_string()
            || !dqvn::irc_tls_mode_from_string(j["tls"].get<std::string>(), settings.tls)) {
            throw std::invalid_argument(
                "IrcSettings: \"tls\" must be \"off\" or \"noauth\"");
        }
    }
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

    // Optional string fields whose getters read the value directly.  A wrong
    // type here would otherwise surface from the getter as
    // nlohmann::json::type_error, which is not the std::runtime_error this
    // header promises.  Absent or null means unset; the checks below cover the
    // nested copies (node.comment, node.nodeKeyPair, client.comment,
    // client.clientKeyPair).
    if (document_.contains("callsign") && !document_["callsign"].is_null()
            && !document_["callsign"].is_string())
        throw std::runtime_error("\"callsign\" must be a string");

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
    if (!node.contains("submissionsDir") || !node["submissionsDir"].is_string())
        throw std::runtime_error("\"node.submissionsDir\" must be a string");
    require_usable_directory(node, "qslStateDir", "node.qslStateDir");
    require_usable_directory(node, "qslsDir", "node.qslsDir");
    if (node.contains("comment") && !node["comment"].is_null()
            && !node["comment"].is_string())
        throw std::runtime_error("\"node.comment\" must be a string");
    if (node.contains("nodeKeyPair") && !node["nodeKeyPair"].is_null()
            && !node["nodeKeyPair"].is_string())
        throw std::runtime_error("\"node.nodeKeyPair\" must be a string");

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
    if (node.contains("lruIdCacheSize") &&
            (!node["lruIdCacheSize"].is_number_integer()
                || node["lruIdCacheSize"].get<int>() < 0))
        throw std::runtime_error("\"node.lruIdCacheSize\" must be a non-negative integer");
    if (node.contains("maxTtl") &&
            (!node["maxTtl"].is_number_integer() || node["maxTtl"].get<int>() < 0))
        throw std::runtime_error("\"node.maxTtl\" must be a non-negative integer");
    require_integer_at_least(node, "maxJsonDepth", 1, "node.maxJsonDepth",
                             "must be at least 1");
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

    // Store, sync and quiesce settings (M5, T21).  A non-positive bound is a
    // misconfiguration: each of these values names a quantity that has to exist
    // for the store to work, except storeMinFreeMiB, where 0 means no
    // free-space guard at all.  The budgets still counted in bytes
    // (maxBucketBytes, syncMaxBytes) are compared as int64_t because a file or
    // page size can exceed what an int holds.
    require_integer_at_least(node, "treeCacheMiB", 1, "node.treeCacheMiB",
                             "must be at least 1 MiB");
    require_integer_at_least(node, "bucketIndexCacheMiB", 1,
                             "node.bucketIndexCacheMiB", "must be at least 1 MiB");
    require_integer_at_least(node, "maxEntriesPerBucket", 1,
                             "node.maxEntriesPerBucket", "must be at least 1");
    require_integer_at_least(node, "compactionThreshold", 1,
                             "node.compactionThreshold", "must be in 1-100");
    // The threshold is a percentage of a file, so it is bounded above as well
    // as below: 0 would compact every bucket on every pass, and past 100 no
    // file could ever reach it.
    if (node.contains("compactionThreshold") &&
            node["compactionThreshold"].is_number_integer() &&
            node["compactionThreshold"].get<int64_t>() > 100) {
        throw std::runtime_error("\"node.compactionThreshold\" must be in 1-100");
    }
    require_integer_at_least(node, "maxBucketBytes", 1, "node.maxBucketBytes",
                             "must be at least 1 byte");
    require_integer_at_least(node, "checkpointJournalMiB", 1,
                             "node.checkpointJournalMiB", "must be at least 1 MiB");
    require_integer_at_least(node, "checkpointIntervalSec", 1,
                             "node.checkpointIntervalSec",
                             "must be a positive number of seconds");
    require_integer_at_least(node, "storeMinFreeMiB", 0, "node.storeMinFreeMiB",
                             "must be non-negative");
    require_integer_at_least(node, "storeMaxMiB", 1, "node.storeMaxMiB",
                             "must be at least 1 MiB");
    require_integer_at_least(node, "syncInterval", 1, "node.syncInterval",
                             "must be a positive number of seconds");
    require_integer_at_least(node, "syncMaxRecords", 1, "node.syncMaxRecords",
                             "must be at least 1");
    require_integer_at_least(node, "syncMaxBytes", 1, "node.syncMaxBytes",
                             "must be at least 1 byte");
    require_integer_at_least(node, "syncMaxBuckets", 1, "node.syncMaxBuckets",
                             "must be at least 1");
    require_integer_at_least(node, "quiesceTimeoutSec", 1,
                             "node.quiesceTimeoutSec",
                             "must be a positive number of seconds");

    // The callsign signing key cache is a bound on memory, not on the store:
    // the keys are kept on disk, and 0 is legal and means "read every key from
    // its file", as node.lruIdCacheSize's 0 does for the identity key cache.
    require_integer_at_least(node, "callsignPubKeyCacheSize", 0,
                             "node.callsignPubKeyCacheSize",
                             "must be a non-negative integer");
    require_integer_at_least(node, "pendingMessageMax", 1,
                             "node.pendingMessageMax",
                             "must be at least 1");
    require_integer_at_least(node, "pendingMessageTimeoutSec", 1,
                             "node.pendingMessageTimeoutSec",
                             "must be a positive number of seconds");
    require_integer_at_least(node, "maxQslSignatures", 1,
                             "node.maxQslSignatures",
                             "must be at least 1");

    const nlohmann::json& client = document_["client"];
    if (client.contains("assumePort") && !client["assumePort"].is_number_integer())
        throw std::runtime_error("\"client.assumePort\" must be an integer");
    if (client.contains("comment") && !client["comment"].is_null()
            && !client["comment"].is_string())
        throw std::runtime_error("\"client.comment\" must be a string");
    if (client.contains("clientKeyPair") && !client["clientKeyPair"].is_null()
            && !client["clientKeyPair"].is_string())
        throw std::runtime_error("\"client.clientKeyPair\" must be a string");
    if (!client.contains("callsignKeyDir") || !client["callsignKeyDir"].is_string())
        throw std::runtime_error("\"client.callsignKeyDir\" must be a string");

    // The client's two record stores must name usable directories.  The check
    // covers the defaults as well as explicit overrides.
    require_usable_directory(client, "qsosDir", "client.qsosDir");
    require_usable_directory(client, "qslsDir", "client.qslsDir");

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
    require_integer_at_least(client, "maxJsonDepth", 1, "client.maxJsonDepth",
                             "must be at least 1");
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
    if (client.contains("lruIdCacheSize")
            && (!client["lruIdCacheSize"].is_number_integer()
                || client["lruIdCacheSize"].get<int>() < 0))
        throw std::runtime_error("\"client.lruIdCacheSize\" must be a non-negative integer");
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

    // Submission settings (M5, T21).  A zero or negative ack timeout would have
    // the client give up before a node could answer.
    require_integer_at_least(client, "submitAckTimeout", 1,
                             "client.submitAckTimeout",
                             "must be a positive number of seconds");
    require_integer_at_least(client, "pendingMessageMax", 1,
                             "client.pendingMessageMax",
                             "must be at least 1");
    require_integer_at_least(client, "pendingMessageTimeoutSec", 1,
                             "client.pendingMessageTimeoutSec",
                             "must be a positive number of seconds");
    require_integer_at_least(client, "qslCursorSkewSec", 0,
                             "client.qslCursorSkewSec",
                             "must be non-negative");
    require_integer_at_least(client, "catchupTimeoutSec", 1,
                             "client.catchupTimeoutSec",
                             "must be a positive number of seconds");
    require_integer_at_least(client, "catchupIdleTimeoutSec", 1,
                             "client.catchupIdleTimeoutSec",
                             "must be a positive number of seconds");

    // Identity ids are namespaced by component kind: a node id begins with
    // "N_" and a client id with "C_", so an id says what may claim it (see
    // Identity.h).  An absent, null, or empty id is the first-run state that
    // generates one; anything else must be valid in its own namespace, and the
    // two must not name the same component.
    if (node.contains("nodeId") && node["nodeId"].is_string()
            && client.contains("clientId") && client["clientId"].is_string()
            && !node["nodeId"].get<std::string>().empty()
            && node["nodeId"].get<std::string>() == client["clientId"].get<std::string>())
        throw std::runtime_error("\"node.nodeId\" and \"client.clientId\" must not be the same id");
    if (node.contains("nodeId") && !node["nodeId"].is_null()) {
        if (!node["nodeId"].is_string())
            throw std::runtime_error("\"node.nodeId\" must be a string");
        const std::string id = node["nodeId"].get<std::string>();
        if (!id.empty() && !dqvn::is_valid_node_id(id))
            throw std::runtime_error(
                "\"node.nodeId\" must be a node id (\"N_\" followed by 1-32 alphanumeric characters)");
    }
    if (client.contains("clientId") && !client["clientId"].is_null()) {
        if (!client["clientId"].is_string())
            throw std::runtime_error("\"client.clientId\" must be a string");
        const std::string id = client["clientId"].get<std::string>();
        if (!id.empty() && !dqvn::is_valid_client_id(id))
            throw std::runtime_error(
                "\"client.clientId\" must be a client id (\"C_\" followed by 1-32 alphanumeric characters)");
    }

    // If present and non-null, subscribe must be an array of valid callsign
    // patterns: at most 256 entries, each a valid pattern (see Subscription.h).
    if (client.contains("subscribe") && !client["subscribe"].is_null()) {
        if (!client["subscribe"].is_array())
            throw std::runtime_error(
                "\"client.subscribe\" must be an array");
        const nlohmann::json& list = client["subscribe"];
        if (list.size() > dqvn::kMaxSubscriptionPatterns)
            throw std::runtime_error(
                "\"client.subscribe\" has " + std::to_string(list.size())
                + " patterns; maximum is "
                + std::to_string(dqvn::kMaxSubscriptionPatterns));
        for (std::size_t i = 0; i < list.size(); ++i) {
            const nlohmann::json& entry = list[i];
            if (!entry.is_string())
                throw std::runtime_error(
                    "\"client.subscribe\" entries must be strings");
            const std::string pattern = entry.get<std::string>();
            const std::string error = dqvn::callsign_pattern_error(pattern);
            if (!error.empty())
                throw std::runtime_error(
                    "\"client.subscribe\" entry " + std::to_string(i) + " \""
                    + pattern + "\" is invalid: " + error);
        }
    }

    // Parse every network entry so a structurally bad entry fails here at load
    // time rather than later from a getter.
    (void)networks();
}

} // namespace dqvn::config
