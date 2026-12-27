// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Bounded JSON parsing for input that can come from the network or from
// peer-populated stores.  The frame-size limit bounds bytes, not nesting depth:
// a deeply nested document can overflow the stack when nlohmann's recursive
// operations copy, dump, or walk the parsed tree.  Every parse of such input
// therefore goes through parse_json_bounded(), which rejects a container
// nested deeper than the configured maximum.
//
// The maximum is process-wide and comes from node.maxJsonDepth for a node and
// client.maxJsonDepth for a client (see Config.h); the node and client
// executables set it from their configuration at startup.  The library default
// matches the shipped configuration default.

#ifndef DQVN_JSONPARSE_H
#define DQVN_JSONPARSE_H

#include <cstddef>
#include <string>

#include <nlohmann/json.hpp>

namespace dqvn
{

    // Default maximum JSON nesting depth: an object or array counts as one
    // level, so the depth is the number of containers on the path from the
    // document root to the deepest value.  A root object is depth 1.
    constexpr std::size_t kDefaultMaxJsonDepth = 64;

    // The process-wide maximum nesting depth enforced by parse_json_bounded()
    // and check_json_depth().  Starts at kDefaultMaxJsonDepth.
    std::size_t max_json_depth();

    // Set the process-wide maximum nesting depth.  Throws std::invalid_argument
    // for 0: every valid JSON document has a root value, and a limit of zero
    // would refuse every container without a diagnostic that names the cause.
    void set_max_json_depth(std::size_t depth);

    // Thrown when a JSON document nests containers deeper than the limit.  It
    // derives from nlohmann::json::exception so every existing catch block
    // that maps malformed JSON to a protocol error or a damaged record does the
    // same for an over-depth document.
    class JsonDepthExceeded : public nlohmann::json::exception
    {
    public:
        JsonDepthExceeded(std::size_t depth, std::size_t max_depth);
    };

    // Check one nlohmann parser callback event against `max_depth`.  The
    // callback's `depth` is the number of containers already open, so an
    // object_start or array_start event at depth `max_depth` would open level
    // max_depth + 1 and is refused with JsonDepthExceeded.
    void check_json_depth(int depth,
                          nlohmann::json::parse_event_t event,
                          std::size_t max_depth);

    // Parse `text` as one JSON document, rejecting nesting deeper than the
    // configured maximum (parse_json_bounded(text)) or `max_depth`.
    nlohmann::json parse_json_bounded(const std::string& text);
    nlohmann::json parse_json_bounded(const std::string& text, std::size_t max_depth);

    // Find the first floating-point value in `value`, returning true and
    // setting `bad_path` to its dotted/indexed path under `path`.  Iterative
    // rather than recursive so the walker itself cannot overflow the stack,
    // whatever the tree depth.  Shared by the qsl_v1 and pair validator awards
    // checks.
    bool find_float_in_json(const nlohmann::json& value,
                            const std::string& path,
                            std::string& bad_path);
}

#endif // DQVN_JSONPARSE_H
