// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "JsonParse.h"

#include <atomic>
#include <functional>
#include <stdexcept>
#include <utility>
#include <vector>

namespace dqvn
{

namespace
{

// Process-wide limit, set from the active component's configuration at
// startup.  Atomic because a library may be used from more than one thread in
// tests or a future embedding; the value is only read on parse entry.
std::atomic<std::size_t> g_max_json_depth{kDefaultMaxJsonDepth};

std::string
depth_detail(std::size_t depth, std::size_t max_depth)
{
    return "JSON nesting depth " + std::to_string(depth) + " exceeds maximum "
           + std::to_string(max_depth);
}

// Callback that enforces only the nesting bound.  Duplicate-key rejection is
// layered on top of this by Message::deserialize()'s rejector.
class DepthRejector
{
public:
    explicit DepthRejector(std::size_t max_depth) : max_depth_(max_depth) {}

    bool operator()(int depth, nlohmann::json::parse_event_t event, nlohmann::json&)
    {
        check_json_depth(depth, event, max_depth_);
        return true;
    }

private:
    std::size_t max_depth_;
};

} // namespace

std::size_t
max_json_depth()
{
    return g_max_json_depth.load(std::memory_order_relaxed);
}

void
set_max_json_depth(std::size_t depth)
{
    if (depth == 0)
        throw std::invalid_argument("max JSON depth must be at least 1");
    g_max_json_depth.store(depth, std::memory_order_relaxed);
}

JsonDepthExceeded::JsonDepthExceeded(std::size_t depth, std::size_t max_depth)
    : nlohmann::json::exception(0, depth_detail(depth, max_depth).c_str())
{
}

void
check_json_depth(int depth,
                 nlohmann::json::parse_event_t event,
                 std::size_t max_depth)
{
    // Only a container opens a new nesting level.  Scalars, keys and container
    // ends are at the depth of their enclosing containers, which the start
    // event already checked.
    if (event != nlohmann::json::parse_event_t::object_start
        && event != nlohmann::json::parse_event_t::array_start) {
        return;
    }
    const std::size_t level = static_cast<std::size_t>(depth) + 1;
    if (level > max_depth)
        throw JsonDepthExceeded(level, max_depth);
}

nlohmann::json
parse_json_bounded(const std::string& text)
{
    return parse_json_bounded(text, max_json_depth());
}

nlohmann::json
parse_json_bounded(const std::string& text, std::size_t max_depth)
{
    DepthRejector rejector(max_depth);
    return nlohmann::json::parse(text, std::ref(rejector));
}

bool
find_float_in_json(const nlohmann::json& value,
                   const std::string& path,
                   std::string& bad_path)
{
    struct Frame
    {
        const nlohmann::json* value;
        std::string path;
    };

    std::vector<Frame> stack;
    stack.push_back(Frame{&value, path});
    while (!stack.empty()) {
        Frame frame = std::move(stack.back());
        stack.pop_back();
        const nlohmann::json& current = *frame.value;
        if (current.is_number_float()) {
            bad_path = frame.path;
            return true;
        }
        if (current.is_object()) {
            // Push in reverse so the stack pops them in the object's own key
            // order, matching a depth-first recursive walk.
            std::vector<Frame> children;
            children.reserve(current.size());
            for (auto it = current.begin(); it != current.end(); ++it) {
                const std::string child = frame.path.empty()
                    ? it.key()
                    : frame.path + "." + it.key();
                children.push_back(Frame{&it.value(), child});
            }
            for (auto it = children.rbegin(); it != children.rend(); ++it)
                stack.push_back(std::move(*it));
        } else if (current.is_array()) {
            for (std::size_t i = current.size(); i > 0; --i) {
                const std::string child =
                    frame.path + "[" + std::to_string(i - 1) + "]";
                stack.push_back(Frame{&current[i - 1], child});
            }
        }
    }
    return false;
}

} // namespace dqvn
