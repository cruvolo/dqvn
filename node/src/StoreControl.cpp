// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The control channel's dispatcher; see StoreControl.h for what it does and
// for the store seam it dispatches to.

#include "StoreControl.h"

#include <Log.h>

#include <boost/asio/error.hpp>

#include <exception>
#include <stdexcept>
#include <string>
#include <vector>

namespace dqvn::node
{
    StoreControl::StoreControl(boost::asio::io_context& io,
                               std::chrono::seconds quiesce_timeout)
        : quiesce_timeout_(quiesce_timeout)
        , quiesce_deadline_(io)
    {
        // Only a nonsense configuration reaches this: Config refuses a
        // non-positive node.quiesceTimeoutSec, and the node passes that value
        // through unchanged.
        if (quiesce_timeout_.count() <= 0) {
            throw std::invalid_argument(
                "StoreControl: quiesce timeout must be positive");
        }
    }

    StoreControl::~StoreControl() = default;

    void
    StoreControl::set_store_service(StoreService* service)
    {
        service_ = service;
    }

    void
    StoreControl::set_resumed_callback(ResumedCallback callback)
    {
        resumed_callback_ = std::move(callback);
    }

    std::string
    StoreControl::handle_request(const std::string& request_line)
    {
        ControlResponse response;
        try {
            const ControlRequest request = parse_control_request(request_line);
            response = dispatch(request);
        } catch (const ProtocolException& e) {
            // The command refused itself and named the code; the what() text
            // carries the canonical message and the detail, which is what the
            // operator needs to fix the request.
            Log::debug() << "control channel: refusing command: " << e.what();
            response.ok = false;
            response.error_num = e.error_num();
            response.error_msg = e.what();
        } catch (const std::exception& e) {
            // A fault on this side, not the operator's: the store threw, or
            // something below it did.  ERR_INTERNAL says so; the text is
            // logged in full here because the reply may be brief.
            Log::error() << "control channel: command failed: " << e.what();
            response.ok = false;
            response.error_num = ERR_INTERNAL;
            response.error_msg = e.what();
        } catch (...) {
            Log::error() << "control channel: command failed (unknown "
                            "exception type)";
            response.ok = false;
            response.error_num = ERR_INTERNAL;
            response.error_msg = "unknown exception in control command";
        }
        return format_control_response(response);
    }

    ControlResponse
    StoreControl::dispatch(const ControlRequest& request)
    {
        ControlResponse response;

        switch (request.command) {
        case ControlCommand::info:
            note_read_only_while_quiesced(request.command);
            response.ok = true;
            response.body = nlohmann::json{{"result", require_service().info()}};
            return response;

        case ControlCommand::verify:
            // The read-only commands are the ones that run while the store is
            // stopped; the note says so before the command reads, so a log that
            // shows a verify outlasting an export explains itself.
            note_read_only_while_quiesced(request.command);
            response.ok = true;
            response.body = nlohmann::json{
                {"result", require_service().verify(request.params.value("deep", false))}};
            return response;

        case ControlCommand::compact: {
            refuse_if_quiesced(request.command);
            // parse_control_request() checked that every entry is a 16-bit
            // bucket id, so this conversion cannot narrow a value.
            std::vector<std::uint16_t> buckets;
            for (const nlohmann::json& id :
                 request.params.value("buckets", nlohmann::json::array())) {
                buckets.push_back(id.get<std::uint16_t>());
            }
            response.ok = true;
            response.body =
                nlohmann::json{{"result", require_service().compact(buckets)}};
            return response;
        }

        case ControlCommand::evict:
            refuse_if_quiesced(request.command);
            // Eviction is the M8/M14 policy file and its certificates (16.2);
            // the command is part of the channel's vocabulary so the tool that
            // carries it is already complete, but there is nothing behind it
            // in this release.
            throw ProtocolException(ERR_INTERNAL,
                                    "evict is not available in this release");

        case ControlCommand::export_store:
            quiesce_store();
            response.ok = true;
            response.body = nlohmann::json{{"state", "quiesced"}};
            return response;

        case ControlCommand::resume:
            resume_store("resume command");
            response.ok = true;
            response.body = nlohmann::json{{"state", "active"}};
            return response;

        case ControlCommand::unknown:
            break;
        }

        // parse_control_request() refuses a command word it does not know, so
        // this is reachable only if that check stops covering a case.
        throw ProtocolException(ERR_INTERNAL,
                                "no handler for that control command");
    }

    StoreService&
    StoreControl::require_service()
    {
        if (!service_) {
            throw ProtocolException(
                ERR_INTERNAL,
                "no submission store is attached to this node");
        }
        return *service_;
    }

    void
    StoreControl::note_read_only_while_quiesced(ControlCommand command)
    {
        if (!quiesced_)
            return;
        // Every command runs on the io_context thread, and a long one holds it:
        // this is the line that explains why a resume or a space re-check was
        // late, and it is at info because it is operator-visible state rather
        // than a fault (22.1).
        Log::info() << "control channel: serving " << control_command_word(command)
                    << " while the store is quiesced for an export; the command reads a "
                       "consistent snapshot, and every other handler waits behind it";
    }

    void
    StoreControl::refuse_if_quiesced(ControlCommand command)
    {
        if (!quiesced_)
            return;
        throw ProtocolException(ERR_STORE_PAUSED,
                                std::string(control_command_word(command))
                                    + " is not available while the store is "
                                      "quiesced for an export");
    }

    void
    StoreControl::quiesce_store()
    {
        // A second export while one is already in progress is answered with
        // the state rather than refused: the store is stopped, which is what
        // the caller asked for.  The deadline is deliberately not refreshed,
        // so a command in a loop cannot hold the store stopped forever.
        if (quiesced_)
            return;

        // The store stops first, and a failure to stop it leaves the node
        // un-quiesced: the operator is told the export could not start rather
        // than being told it did.
        if (service_)
            service_->quiesce();

        quiesced_ = true;
        arm_quiesce_deadline();
        Log::info() << "control channel: store quiesced for export; resumes "
                       "automatically in " << quiesce_timeout_.count()
                    << "s unless a resume arrives";
    }

    void
    StoreControl::resume_store(const char* reason)
    {
        if (!quiesced_)
            return;

        // The store starts first.  A resume that cannot take writer.lock back
        // or reopen the journal leaves the store stopped, and the operator is
        // told the command failed rather than told the store is active; the
        // quiesce deadline stays armed, so the safety net tries again.
        if (service_)
            service_->resume();

        quiesced_ = false;
        quiesce_deadline_.cancel();
        Log::info() << "control channel: store resumed (" << reason << ")";
        if (resumed_callback_) {
            try {
                resumed_callback_();
            } catch (const std::exception& e) {
                Log::error() << "control channel: resume notification failed: "
                             << e.what();
            }
        }
    }

    void
    StoreControl::arm_quiesce_deadline()
    {
        quiesce_deadline_.expires_after(quiesce_timeout_);
        quiesce_deadline_.async_wait([this](const boost::system::error_code& error) {
            on_quiesce_timeout(error);
        });
    }

    void
    StoreControl::on_quiesce_timeout(const boost::system::error_code& error)
    {
        if (error == boost::asio::error::operation_aborted)
            return;                     // a resume cancelled the deadline

        // A deadline that came due just as a resume arrived has nothing left
        // to do: the store is already running again.
        if (!quiesced_)
            return;

        // The safety net: the operator's tool died, or its copy failed, and no
        // resume is coming.  The store starts again rather than staying
        // stopped until someone notices.  A resume that fails -- the export
        // tool is still holding writer.lock -- leaves the store quiesced and
        // re-arms the deadline, so the retry is the safety net rather than a
        // single attempt.
        Log::warn() << "control channel: no resume within "
                    << quiesce_timeout_.count()
                    << "s; resuming the store (the export did not complete)";
        try {
            resume_store("quiesce timeout");
        } catch (const std::exception& e) {
            Log::error() << "control channel: resuming the store after the quiesce "
                            "timeout failed: " << e.what() << "; it stays quiesced and the "
                            "resume will be retried in " << quiesce_timeout_.count() << "s";
            arm_quiesce_deadline();
        } catch (...) {
            Log::error() << "control channel: resuming the store after the quiesce "
                            "timeout failed (unknown exception type); it stays quiesced and "
                            "the resume will be retried in " << quiesce_timeout_.count() << "s";
            arm_quiesce_deadline();
        }
    }
}
