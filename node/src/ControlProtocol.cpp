// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The control channel's wire vocabulary; see ControlProtocol.h for the
// request and response shapes and for the error numbers each refusal uses.

#include "ControlProtocol.h"

#include <JsonParse.h>
#include <Util.h>

#include <cstdint>
#include <initializer_list>
#include <string>

namespace dqvn::node
{
    namespace
    {
        // The largest bucket id a 16-bit tree has: a bucket is named by its
        // 16-bit id spelled one hex nibble per path component (16.1).
        constexpr std::int64_t kMaxBucketId = 0xffff;

        // Throw ERR_BAD_FIELD unless every member of `params` is named in
        // `allowed`.  A parameter the command does not take is refused rather
        // than ignored: a silently unread field is how a typo (`{"buckets":
        // ...}` spelled `{"bucket": ...}`) or a newer tool's field becomes a
        // command that appears to work and does something else.
        void
        require_only(const nlohmann::json& params,
                     std::initializer_list<const char*> allowed)
        {
            for (auto it = params.begin(); it != params.end(); ++it) {
                bool known = false;
                for (const char* name : allowed) {
                    if (it.key() == name) {
                        known = true;
                        break;
                    }
                }
                if (!known)
                    throw ProtocolException(
                        ERR_BAD_FIELD,
                        "unknown parameter \"" + sanitize_log_text(it.key()) + "\"");
            }
        }

        // Whether `value` is an integer in the range of a 16-bit bucket id.
        bool
        is_bucket_id(const nlohmann::json& value)
        {
            if (!value.is_number_integer())
                return false;
            if (value.is_number_unsigned())
                return value.get<std::uint64_t>() <= static_cast<std::uint64_t>(kMaxBucketId);
            const std::int64_t signed_value = value.get<std::int64_t>();
            return signed_value >= 0 && signed_value <= kMaxBucketId;
        }

        // Whether `value` is an integer of at least `minimum`.
        bool
        is_integer_at_least(const nlohmann::json& value, std::int64_t minimum)
        {
            if (!value.is_number_integer())
                return false;
            if (value.is_number_unsigned())
                return value.get<std::uint64_t>() >= static_cast<std::uint64_t>(minimum);
            return value.get<std::int64_t>() >= minimum;
        }

        // Refuse a request whose "buckets" member is not a list of bucket ids.
        void
        require_bucket_list(const nlohmann::json& buckets)
        {
            if (!buckets.is_array())
                throw ProtocolException(ERR_BAD_FIELD,
                                        "\"buckets\" must be an array of bucket ids");
            for (const nlohmann::json& id : buckets) {
                if (!is_bucket_id(id))
                    throw ProtocolException(
                        ERR_BAD_FIELD,
                        "every \"buckets\" entry must be an integer from 0 to "
                            + std::to_string(kMaxBucketId) + " (got " + id.dump() + ")");
            }
        }
    }

    const char*
    control_command_word(ControlCommand command)
    {
        switch (command) {
        case ControlCommand::info:
            return "info";
        case ControlCommand::verify:
            return "verify";
        case ControlCommand::compact:
            return "compact";
        case ControlCommand::evict:
            return "evict";
        case ControlCommand::export_store:
            return "export";
        case ControlCommand::resume:
            return "resume";
        case ControlCommand::unknown:
            break;
        }
        return "";
    }

    ControlCommand
    control_command_from_word(const std::string& word)
    {
        if (word == "info")
            return ControlCommand::info;
        if (word == "verify")
            return ControlCommand::verify;
        if (word == "compact")
            return ControlCommand::compact;
        if (word == "evict")
            return ControlCommand::evict;
        if (word == "export")
            return ControlCommand::export_store;
        if (word == "resume")
            return ControlCommand::resume;
        return ControlCommand::unknown;
    }

    ControlRequest
    parse_control_request(const std::string& line)
    {
        nlohmann::json request_json;
        try {
            request_json = parse_json_bounded(line);
        } catch (const nlohmann::json::exception& e) {
            throw ProtocolException(ERR_BAD_FRAME,
                                    std::string("the request is not valid JSON: ")
                                        + sanitize_log_text(e.what()));
        }
        if (!request_json.is_object()) {
            throw ProtocolException(ERR_BAD_FRAME,
                                    "the request is not a JSON object");
        }

        if (!request_json.contains("protocol")) {
            throw ProtocolException(ERR_MISSING_HEADER_FIELD,
                                    "\"protocol\" is absent");
        }
        if (!request_json["protocol"].is_number_integer()) {
            throw ProtocolException(
                ERR_BAD_FIELD,
                "\"protocol\" must be the integer "
                    + std::to_string(kControlProtocolVersion) + " (got "
                    + sanitize_log_text(request_json["protocol"].dump()) + ")");
        }
        if (request_json["protocol"] != kControlProtocolVersion) {
            throw ProtocolException(
                ERR_BAD_FIELD,
                "unsupported control protocol version "
                    + sanitize_log_text(request_json["protocol"].dump())
                    + " (this node speaks "
                    + std::to_string(kControlProtocolVersion) + ")");
        }

        if (!request_json.contains("cmd")) {
            throw ProtocolException(ERR_MISSING_HEADER_FIELD, "\"cmd\" is absent");
        }
        if (!request_json["cmd"].is_string()) {
            throw ProtocolException(ERR_BAD_FIELD, "\"cmd\" must be a string");
        }
        const std::string word = request_json["cmd"].get<std::string>();
        const ControlCommand command = control_command_from_word(word);
        if (command == ControlCommand::unknown) {
            throw ProtocolException(ERR_UNKNOWN_MSG_TYPE,
                                    "unknown control command \""
                                        + sanitize_log_text(word) + "\"");
        }

        // What is left of the object is the command's parameters.  Each
        // command's set is checked here, so the dispatcher that acts on them
        // may read them with json::value() and its own default.
        nlohmann::json params = std::move(request_json);
        params.erase("protocol");
        params.erase("cmd");

        switch (command) {
        case ControlCommand::info:
        case ControlCommand::export_store:
        case ControlCommand::resume:
            require_only(params, {});
            break;

        case ControlCommand::verify:
            require_only(params, {"deep"});
            if (params.contains("deep") && !params["deep"].is_boolean()) {
                throw ProtocolException(ERR_BAD_FIELD,
                                        "\"deep\" must be true or false");
            }
            break;

        case ControlCommand::compact:
            require_only(params, {"buckets"});
            if (params.contains("buckets"))
                require_bucket_list(params["buckets"]);
            break;

        case ControlCommand::evict:
            require_only(params, {"olderThanDays"});
            if (!params.contains("olderThanDays")) {
                throw ProtocolException(ERR_MISSING_HEADER_FIELD,
                                        "\"olderThanDays\" is required");
            }
            if (!is_integer_at_least(params["olderThanDays"], 1)) {
                throw ProtocolException(
                    ERR_BAD_FIELD,
                    "\"olderThanDays\" must be a positive integer (got "
                        + sanitize_log_text(params["olderThanDays"].dump()) + ")");
            }
            break;

        case ControlCommand::unknown:
            // control_command_from_word() above refused it.
            break;
        }

        ControlRequest request;
        request.protocol = kControlProtocolVersion;
        request.command = command;
        request.params = std::move(params);
        return request;
    }

    std::string
    build_control_request(ControlCommand command, const nlohmann::json& params)
    {
        const char* word = control_command_word(command);
        if (*word == '\0') {
            throw std::invalid_argument(
                "build_control_request: no command word for that command");
        }

        nlohmann::json request_json =
            params.is_object() ? params : nlohmann::json::object();
        request_json["protocol"] = kControlProtocolVersion;
        request_json["cmd"] = word;
        return request_json.dump();
    }

    std::string
    format_control_response(const ControlResponse& response)
    {
        nlohmann::json response_json = nlohmann::json::object();
        if (response.ok) {
            response_json["ok"] = true;
            if (response.body.is_object()) {
                for (auto it = response.body.begin(); it != response.body.end(); ++it)
                    response_json[it.key()] = it.value();
            }
        } else {
            response_json["ok"] = false;
            response_json["errorNum"] = response.error_num;
            response_json["errorMsg"] = sanitize_utf8(response.error_msg);
        }
        return response_json.dump();
    }

    ControlResponse
    parse_control_response(const std::string& line)
    {
        ControlResponse response;
        nlohmann::json response_json;
        try {
            response_json = parse_json_bounded(line);
        } catch (const nlohmann::json::exception& e) {
            response.error_num = ERR_BAD_FRAME;
            response.error_msg =
                std::string("the response is not valid JSON: ")
                    + sanitize_log_text(e.what());
            return response;
        }

        if (!response_json.is_object() || !response_json.contains("ok")
            || !response_json["ok"].is_boolean()) {
            response.error_num = ERR_BAD_FRAME;
            response.error_msg =
                "the response is not an object with a boolean \"ok\"";
            return response;
        }

        response.ok = response_json["ok"].get<bool>();
        response_json.erase("ok");
        if (response.ok) {
            response.body = std::move(response_json);
            return response;
        }

        if (response_json.contains("errorNum") && response_json["errorNum"].is_number_integer())
            response.error_num = response_json["errorNum"].get<int>();
        if (response_json.contains("errorMsg") && response_json["errorMsg"].is_string())
            response.error_msg = response_json["errorMsg"].get<std::string>();
        if (response.error_msg.empty()) {
            // A refusal with no message of its own still has to say something
            // a person can read; the canonical text for the number is the
            // fallback, and a number with no text at all gets a plain line.
            response.error_msg = protocol_error_message(response.error_num);
            if (response.error_msg.empty())
                response.error_msg = "the node refused the command";
        }
        return response;
    }
}
