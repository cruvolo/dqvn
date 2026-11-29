// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "MessageHistory.h"

#include "Base64.h"

#include <cstdint>
#include <exception>
#include <string>
#include <vector>

namespace dqvn
{

namespace
{

// Key a nonce by its decoded bytes, not by its wire spelling.  Base64 has
// several spellings for the same bytes (the standard and url-safe alphabets,
// optional '=' padding, ignored ASCII whitespace); recording the text would
// track each spelling separately, so a replay that merely re-spells the nonce
// would be accepted.  A nonce that does not decode is keyed by its raw text:
// validate_common() refuses such a nonce before it reaches the history, but a
// repeated malformed frame is still a duplicate.  The leading tag byte keeps
// the two key spaces from colliding.  The decoded length is deliberately not
// checked here: the wire check requires 16 bytes, and this keying is defense
// in depth against a duplicate short or long nonce that arrives some other way.
std::string
nonce_key(const std::string& nonce)
{
    try {
        const std::vector<uint8_t> decoded = Base64::decode(nonce);
        std::string key("b");
        key.append(decoded.begin(), decoded.end());
        return key;
    } catch (const std::exception&) {
        return std::string("r") + nonce;
    }
}

}

MessageHistory::MessageHistory(int num_message_ids_tracked,
                               int num_nonces_tracked)
{
    set_limits(num_message_ids_tracked, num_nonces_tracked);
}

void
MessageHistory::set_limits(int num_message_ids_tracked,
                           int num_nonces_tracked)
{
    num_message_ids_tracked_ = num_message_ids_tracked;
    num_nonces_tracked_ = num_nonces_tracked;

    // A disabled field holds no history at all, so re-enabling it later starts
    // empty rather than with whatever was left over.
    if (num_message_ids_tracked_ <= 0) {
        msg_ids_.clear();
        known_msg_ids_.clear();
    } else {
        while (static_cast<int>(msg_ids_.size()) > num_message_ids_tracked_) {
            known_msg_ids_.erase(msg_ids_.front());
            msg_ids_.pop_front();
        }
    }

    if (num_nonces_tracked_ <= 0) {
        nonces_.clear();
        known_nonces_.clear();
    } else {
        while (static_cast<int>(nonces_.size()) > num_nonces_tracked_) {
            known_nonces_.erase(nonces_.front());
            nonces_.pop_front();
        }
    }
}

void
MessageHistory::record(const std::string& msg_id, const std::string& nonce)
{
    // Check both fields before recording either: a message refused for a
    // reused nonce must not leave its fresh message id in the history, or a
    // corrected retry of the same message would be refused as a duplicate.
    if (num_message_ids_tracked_ > 0 && !msg_id.empty() && known_msg_ids_.find(msg_id) != known_msg_ids_.end()) {
        throw ProtocolException(ERR_MESSAGEID_INVALID, "msgId \"" + msg_id + "\" was already seen");
    }

    // The nonce window holds decoded nonce bytes, not wire text (see
    // nonce_key()), so a replay cannot slip past by re-spelling the nonce.
    // The key is computed only when the window is enabled and there is a
    // nonce, and once for both the check and the record.
    const bool track_nonce = num_nonces_tracked_ > 0 && !nonce.empty();
    std::string key;
    if (track_nonce)
        key = nonce_key(nonce);

    if (track_nonce && known_nonces_.find(key) != known_nonces_.end()) {
        throw ProtocolException(ERR_NONCE_INVALID, "nonce \"" + nonce + "\" was already seen");
    }

    if (num_message_ids_tracked_ > 0 && !msg_id.empty())
        remember(msg_ids_, known_msg_ids_, num_message_ids_tracked_, msg_id);
    if (track_nonce)
        remember(nonces_, known_nonces_, num_nonces_tracked_, key);
}

void
MessageHistory::remember(std::deque<std::string>& order,
                         std::unordered_set<std::string>& known,
                         int tracked,
                         const std::string& value)
{
    order.push_back(value);
    known.insert(value);
    while (static_cast<int>(order.size()) > tracked) {
        known.erase(order.front());
        order.pop_front();
    }
}

void
MessageHistory::clear()
{
    msg_ids_.clear();
    known_msg_ids_.clear();
    nonces_.clear();
    known_nonces_.clear();
}

} // namespace dqvn
