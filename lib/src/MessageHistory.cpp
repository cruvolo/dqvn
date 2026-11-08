// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "MessageHistory.h"

namespace dqvn
{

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
    if (num_nonces_tracked_ > 0 && !nonce.empty() && known_nonces_.find(nonce) != known_nonces_.end()) {
        throw ProtocolException(ERR_NONCE_INVALID, "nonce \"" + nonce + "\" was already seen");
    }

    if (num_message_ids_tracked_ > 0 && !msg_id.empty())
        remember(msg_ids_, known_msg_ids_, num_message_ids_tracked_, msg_id);
    if (num_nonces_tracked_ > 0 && !nonce.empty())
        remember(nonces_, known_nonces_, num_nonces_tracked_, nonce);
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
