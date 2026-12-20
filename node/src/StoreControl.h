// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The node's half of the local control channel (T17, DQ16,
// docs/hash-storage.md 22.1): the endpoint Platform installs carries one-line
// JSON commands, and this class turns each one into either a store operation
// or a change to the node's quiesce state and formats the reply.
//
// The store itself is a separate object: StoreService below is the seam it
// plugs into, and the node attaches NodeStoreService over the store it opens.
// That service serves `info`, `verify` and the export/resume handshake through
// the store's mutator thread (T16c, T27); `compact` and the rest of the
// `store-*` vocabulary (T42) refuse themselves with ERR_INTERNAL and a message
// naming the task.  What is complete here is the channel, the command
// vocabulary and its validation, the two-step export handshake with the store
// stopped behind it, the timeout that is its safety net, and the
// ERR_STORE_PAUSED answer a submission gets while the store is stopped.
//
// Threading: every method runs on the node's io_context thread (the handler
// Platform calls runs there, and so does the quiesce timer), so the state
// below needs no lock.  A quiesce deadline is pending only while the store is
// quiesced; the destructor cancels it, so the object must be destroyed after
// the io_context has stopped, as ControlChannelHandle's contract requires of
// the handle that owns the endpoint.

#ifndef DQVN_NODE_STORECONTROL_H
#define DQVN_NODE_STORECONTROL_H

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "ControlProtocol.h"

namespace dqvn::node
{
    // What the control channel can ask of the submission store.  The node
    // holds a pointer to one of these; NodeStoreService implements it over the
    // store the node opens.  Every method runs on the io_context thread, and
    // each is expected to keep its own work bounded, because the channel holds
    // the connection until the command returns.
    class StoreService
    {
    public:
        virtual ~StoreService() = default;

        // Read-only commands, allowed while the store is quiesced: they read
        // the files and do not touch the mutator or writer.lock.  `deep`
        // verifies every bucket rather than only the checkpoint and the
        // buckets the journal marks dirty.  A service that does not serve one
        // of them yet refuses it with ERR_INTERNAL rather than answering.
        virtual nlohmann::json info() = 0;
        virtual nlohmann::json verify(bool deep) = 0;

        // Mutating commands, refused while the store is quiesced.  `buckets`
        // is the subset to compact, empty for all of them; `older_than_days`
        // is the eviction cutoff (M8/M14), already checked to be positive.
        virtual nlohmann::json compact(const std::vector<std::uint16_t>& buckets) = 0;
        virtual nlohmann::json evict(int older_than_days) = 0;

        // Stop writing for an export: let the in-flight batch finish, take a
        // checkpoint, and release writer.lock; and its counterpart, which
        // reacquires the lock and reopens the journal.  A failure throws, and
        // the operator sees it as a refused command; a failed resume leaves
        // the store quiesced and the deadline armed to try again.
        virtual void quiesce() = 0;
        virtual void resume() = 0;
    };

    // The control channel's dispatcher and the node's quiesce state.
    class StoreControl
    {
    public:
        // `quiesce_timeout` is node.quiesceTimeoutSec: how long the store
        // stays stopped for an export that is never resumed.
        StoreControl(boost::asio::io_context& io, std::chrono::seconds quiesce_timeout);
        ~StoreControl();

        StoreControl(const StoreControl&) = delete;
        StoreControl& operator=(const StoreControl&) = delete;

        // Attach the store the store-backed commands act on, or detach it with
        // nullptr.  The node attaches one before it installs the channel and
        // holds it for the life of the node, so a command never finds the seam
        // empty; the pointer must stay valid until this object is destroyed.
        void set_store_service(StoreService* service);

        // Callback invoked after a successful resume (the resume command or the
        // quiesce deadline), once the store is active again.  The node uses it
        // to query peers for sync (T33, issue #29).  An exception it throws is
        // caught and logged so a failed notification cannot fail the command.
        using ResumedCallback = std::function<void()>;
        void set_resumed_callback(ResumedCallback callback);

        // Answer one request line, without its LF, with one response line,
        // also without its LF.  This is what the node hands to
        // Platform::install_control_channel().  It never throws: an exception
        // escaping the platform's handler closes the connection without an
        // answer, and one escaping into io_context::run() would end the node.
        std::string handle_request(const std::string& request_line);

        // Whether the store is stopped for an export.  A submission that
        // arrives while this is true is answered with ERR_STORE_PAUSED (305)
        // and the peer retries; that check is the submission handler's, and
        // this accessor is what it reads.
        bool quiesced() const { return quiesced_; }

    private:
        // Run the command, or throw ProtocolException with the refusal's error
        // number and message.
        ControlResponse dispatch(const ControlRequest& request);

        // The attached store, or a refusal when there is none.
        StoreService& require_service();

        // Refuse a command that writes, with ERR_STORE_PAUSED, while the store
        // is stopped for an export.
        void refuse_if_quiesced(ControlCommand command);

        // Note, at info, that a read-only command is being served while the
        // store is stopped: it reads a consistent snapshot, but every other
        // handler, the quiesce deadline included, waits behind it.
        void note_read_only_while_quiesced(ControlCommand command);

        // The export handshake: stop the store and arm the safety net, or
        // start it again (from the resume command or from the timeout).
        void quiesce_store();
        void resume_store(const char* reason);
        void arm_quiesce_deadline();
        void on_quiesce_timeout(const boost::system::error_code& error);

        StoreService* service_ = nullptr;
        ResumedCallback resumed_callback_;
        bool quiesced_ = false;
        std::chrono::seconds quiesce_timeout_;
        boost::asio::steady_timer quiesce_deadline_;
    };
}

#endif
