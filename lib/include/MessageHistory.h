// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_MESSAGEHISTORY_H
#define DQVN_MESSAGEHISTORY_H

#include "ProtocolErrors.h"

#include <cstddef>
#include <deque>
#include <string>
#include <unordered_set>

namespace dqvn
{

    // Bounded, in-memory history of recently accepted message ids and nonces.
    // A repeat of either within the tracked window is refused: the message is
    // a duplicate (the same frame seen twice) or a replay (the same nonce in a
    // new frame), and either must not be processed or relayed a second time.
    //
    // Nothing is persisted: a restart begins with an empty history.  A message
    // older than the tracked window is accepted again, which is the price of
    // holding no state on disk.  A tracked count of 0 disables that field:
    // nothing is recorded and no duplicate is refused.
    //
    // The window is a FIFO of the most recent N values plus a set for O(1)
    // duplicate checks.  One history belongs to a component (see
    // ComponentState::message_history()), not to a single connection, so a
    // duplicate that arrives on a second link is refused as well.
    class MessageHistory
    {
    public:
        MessageHistory() = default;
        MessageHistory(int num_message_ids_tracked, int num_nonces_tracked);

        // Set the window sizes.  Lowering a size evicts the oldest entries;
        // setting it to 0 clears that field and disables its check.
        void set_limits(int num_message_ids_tracked, int num_nonces_tracked);
        int num_message_ids_tracked() const { return num_message_ids_tracked_; }
        int num_nonces_tracked() const { return num_nonces_tracked_; }

        // Record a message id and nonce as seen.  Throws
        // ProtocolException(ERR_MESSAGEID_INVALID) or (ERR_NONCE_INVALID) when
        // the respective value is already in its window.  Both checks run
        // before either value is recorded, so a rejected message leaves the
        // history unchanged.  An empty value is not tracked.
        //
        // A nonce is keyed by its decoded bytes, not by its wire text: the
        // url-safe and standard alphabets, optional padding, and ignored
        // ASCII whitespace are all spellings of one nonce, so every spelling
        // is the same history entry.  The decoded length is not checked here;
        // validate_common() requires 16 bytes on the wire, and keying the
        // bytes is defense in depth so a duplicate short or long nonce is
        // refused should one arrive by another path.  A nonce that does not
        // decode is keyed by its raw text so a repeat of the same malformed
        // frame is still a duplicate.
        void record(const std::string& msg_id, const std::string& nonce);

        void clear();
        std::size_t message_id_count() const { return msg_ids_.size(); }
        std::size_t nonce_count() const { return nonces_.size(); }

    private:
        // Append `value` to the FIFO `order` and its membership set `known`,
        // evicting the oldest entry once the window holds `tracked` values.
        // The caller has already established that the window is enabled and
        // that `value` is not already present.
        void remember(std::deque<std::string>& order,
                      std::unordered_set<std::string>& known,
                      int tracked,
                      const std::string& value);

        std::deque<std::string> msg_ids_;
        std::unordered_set<std::string> known_msg_ids_;
        // Nonce entries hold decoded nonce keys (see nonce_key()), not the
        // wire text.
        std::deque<std::string> nonces_;
        std::unordered_set<std::string> known_nonces_;
        int num_message_ids_tracked_ = 0;
        int num_nonces_tracked_ = 0;
    };

} // namespace dqvn

#endif
