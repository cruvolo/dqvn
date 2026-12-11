// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The wire vocabulary of the node's local control channel (DQ16,
// docs/hash-storage.md 22.1): the command words, the request and response
// objects, and the parsers and formatters for them.
//
// The channel itself belongs to Platform (install_control_channel() and
// request_control()): the AF_UNIX socket or named pipe, its permission, and
// the one-request-per-connection exchange.  This file is only what travels
// over it, so the node daemon and the dqvn-node-remote tool agree on the
// shape of a request and a reply by sharing this file rather than by each
// spelling out its own JSON.
//
// A request is one JSON object:
//
//   {"protocol":1,"cmd":"compact","buckets":[4096,4607]}
//
// and a response is one JSON object, either a success with the command's own
// fields beside "ok":
//
//   {"ok":true,"state":"quiesced"}
//
// or a refusal:
//
//   {"ok":false,"errorNum":305,"errorMsg":"..."}
//
// Every command takes its parameters as further members of the request
// object; parse_control_request() refuses a parameter the command does not
// take, or one of the wrong type, rather than letting it pass unread.  The
// error numbers are the protocol's own (ProtocolErrors.h): ERR_BAD_FRAME for
// a line that is not a JSON object, ERR_MISSING_HEADER_FIELD for an absent
// "protocol", "cmd" or required parameter, ERR_UNKNOWN_MSG_TYPE for a command
// word that names no command, and ERR_BAD_FIELD for a value of the wrong type
// or a parameter the command does not take.  The dispatcher adds two: ERR_INTERNAL
// for a command that needs a store none is attached, and ERR_STORE_PAUSED for
// a store command refused while the store is quiesced for an export.

#ifndef DQVN_NODE_CONTROL_PROTOCOL_H
#define DQVN_NODE_CONTROL_PROTOCOL_H

#include <ProtocolErrors.h>

#include <string>

#include <nlohmann/json.hpp>

namespace dqvn::node
{
    // The control protocol version this node and this tool speak.  Every
    // request carries it, so a future change to the command vocabulary can be
    // refused by an older node rather than misread as the version before it.
    inline constexpr int kControlProtocolVersion = 1;

    // One control command.  `unknown` is what a word that names no command
    // parses to; parse_control_request() refuses that rather than returning
    // it, so a parsed request always carries one of the others.
    enum class ControlCommand {
        info,
        verify,
        compact,
        evict,
        export_store,
        resume,
        unknown,
    };

    // The word that names `command` on the wire.  An unnamed command (the
    // default, ControlCommand::unknown) returns an empty string.
    const char* control_command_word(ControlCommand command);

    // The command `word` names, or ControlCommand::unknown when it names none.
    ControlCommand control_command_from_word(const std::string& word);

    // A parsed request: the protocol version it declared, the command it
    // names, and the object's remaining members, which are that command's
    // parameters.  parse_control_request() has already checked their types,
    // so a caller reads them with json::value() and a default.
    struct ControlRequest
    {
        int protocol = 0;
        ControlCommand command = ControlCommand::unknown;
        nlohmann::json params = nlohmann::json::object();
    };

    // Parse one request line, without its trailing LF.  Throws
    // ProtocolException (see the file comment for the numbers) when the line
    // is not a JSON object, when it declares no protocol version or one this
    // node does not speak, when "cmd" is absent or names no command, or when
    // a parameter is absent, unknown to the command, or of the wrong type.
    ControlRequest parse_control_request(const std::string& line);

    // Build one request line, without a trailing LF.  `params` are the
    // command's parameters, added beside "protocol" and "cmd"; the caller is
    // responsible for giving the command the parameters it takes, which the
    // node's parser then checks.
    std::string build_control_request(ControlCommand command,
                                      const nlohmann::json& params = nlohmann::json::object());

    // A parsed response.  On success `body` is the object's members other than
    // "ok" (the command's own fields); on a refusal `error_num` and
    // `error_msg` are the refusal's, and `body` is left empty.
    struct ControlResponse
    {
        bool ok = false;
        nlohmann::json body = nlohmann::json::object();
        int error_num = 0;
        std::string error_msg;
    };

    // Format a response as one line, without a trailing LF.  A success is
    // `{"ok":true,...}` with `body`'s members merged beside "ok"; a refusal is
    // `{"ok":false,"errorNum":N,"errorMsg":"..."}`.
    std::string format_control_response(const ControlResponse& response);

    // Parse one response line, without its trailing LF.  A line that is not a
    // JSON object, or that carries no boolean "ok", is reported as a refusal
    // with ERR_BAD_FRAME rather than thrown: the caller is a tool that has to
    // say something to its operator either way.
    ControlResponse parse_control_response(const std::string& line);
}

#endif
