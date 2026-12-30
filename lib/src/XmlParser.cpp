// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "XmlParser.h"

#include "Log.h"

#include <expat.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <exception>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(XML_MAJOR_VERSION) \
    && ((XML_MAJOR_VERSION > 2) \
        || (XML_MAJOR_VERSION == 2 && XML_MINOR_VERSION >= 9))
#define DQVN_EXPAT_HAS_64_BIT_POSITION_API 1
#endif

#if defined(XML_MAJOR_VERSION) \
    && ((XML_MAJOR_VERSION > 2) \
        || (XML_MAJOR_VERSION == 2 && XML_MINOR_VERSION >= 6))
#define DQVN_EXPAT_HAS_REPARSE_DEFERRAL_API 1
#endif

namespace dqvn
{
    namespace
    {
        std::size_t
        expat_byte_index(XML_Parser parser)
        {
            if (parser == nullptr) {
                return 0;
            }
#ifdef DQVN_EXPAT_HAS_64_BIT_POSITION_API
            const int64_t index = XML_GetCurrentByteIndex64(parser);
#else
            const XML_Index index = XML_GetCurrentByteIndex(parser);
#endif
            return index > 0 ? static_cast<std::size_t>(index) : 0;
        }

        std::string
        expat_position(XML_Parser parser)
        {
            if (parser == nullptr) {
                return "";
            }
#ifdef DQVN_EXPAT_HAS_64_BIT_POSITION_API
            const uint64_t line = XML_GetCurrentLineNumber64(parser);
            const uint64_t column = XML_GetCurrentColumnNumber64(parser);
#else
            const XML_Size line = XML_GetCurrentLineNumber(parser);
            const XML_Size column = XML_GetCurrentColumnNumber(parser);
#endif
            return " at line " + std::to_string(line)
                   + ", column " + std::to_string(column);
        }

        bool
        equals_ascii_ci(const char* text, const char* lower)
        {
            if (text == nullptr || lower == nullptr) {
                return false;
            }
            while (*text != '\0' && *lower != '\0') {
                unsigned char c = static_cast<unsigned char>(*text);
                if (c >= 'A' && c <= 'Z') {
                    c = static_cast<unsigned char>(c - 'A' + 'a');
                }
                if (c != static_cast<unsigned char>(*lower)) {
                    return false;
                }
                ++text;
                ++lower;
            }
            return *text == '\0' && *lower == '\0';
        }

        const char*
        xml_kind_name(XmlErrorKind kind)
        {
            switch (kind) {
            case XmlErrorKind::malformed:
                return "malformed";
            case XmlErrorKind::truncated:
                return "truncated";
            case XmlErrorKind::invalid_utf8:
                return "invalid_utf8";
            case XmlErrorKind::invalid_character:
                return "invalid_character";
            case XmlErrorKind::doctype_forbidden:
                return "doctype_forbidden";
            case XmlErrorKind::entity_forbidden:
                return "entity_forbidden";
            case XmlErrorKind::unsupported_encoding:
                return "unsupported_encoding";
            case XmlErrorKind::unsupported_version:
                return "unsupported_version";
            case XmlErrorKind::depth_exceeded:
                return "depth_exceeded";
            case XmlErrorKind::input_size_exceeded:
                return "input_size_exceeded";
            case XmlErrorKind::element_count_exceeded:
                return "element_count_exceeded";
            case XmlErrorKind::attribute_count_exceeded:
                return "attribute_count_exceeded";
            case XmlErrorKind::attribute_size_exceeded:
                return "attribute_size_exceeded";
            case XmlErrorKind::text_size_exceeded:
                return "text_size_exceeded";
            case XmlErrorKind::name_size_exceeded:
                return "name_size_exceeded";
            }
            return "unknown";
        }

        bool
        is_xml_char(uint32_t code_point)
        {
            // XML 1.0 production 2 (Char).
            return code_point == 0x9 || code_point == 0xA
                   || code_point == 0xD
                   || (code_point >= 0x20 && code_point <= 0xD7FF)
                   || (code_point >= 0xE000 && code_point <= 0xFFFD)
                   || (code_point >= 0x10000 && code_point <= 0x10FFFF);
        }

        std::string
        limit_message(const char* what, std::size_t limit)
        {
            return std::string(what) + " exceeds maximum of "
                   + std::to_string(limit);
        }
    }

    XmlError::XmlError(XmlErrorKind kind, const std::string& message,
                       std::size_t offset)
        : std::runtime_error(message), kind_(kind), offset_(offset)
    {
    }

    XmlErrorKind
    XmlError::kind() const noexcept
    {
        return kind_;
    }

    std::size_t
    XmlError::offset() const noexcept
    {
        return offset_;
    }

    void
    XmlHandler::on_start_element(std::string_view /*name*/,
                                 const std::vector<XmlAttribute>& /*attributes*/)
    {
    }

    void
    XmlHandler::on_end_element(std::string_view /*name*/)
    {
    }

    void
    XmlHandler::on_text(std::string_view /*text*/)
    {
    }

    struct XmlParser::Impl
    {
        XmlHandler& handler;
        XmlLimits limits;
        XML_Parser parser = nullptr;

        bool finished = false;
        bool failed = false;
        std::size_t input_bytes = 0;
        std::size_t depth = 0;
        std::size_t element_count = 0;
        std::size_t attribute_count = 0;
        std::size_t text_run_bytes = 0;

        // Streaming UTF-8 decoder state.  A multi-byte sequence may be split
        // across feed() calls; the bytes are retained until the sequence is
        // complete or rejected.
        unsigned char utf8_pending[4]{};
        std::size_t utf8_pending_len = 0;
        std::size_t utf8_expected = 0;
        unsigned char utf8_second_lo = 0x80;
        unsigned char utf8_second_hi = 0xBF;

        // First error or callback exception raised inside a C callback, saved
        // until control returns from expat so no C++ exception crosses a C
        // frame.
        bool has_error = false;
        XmlErrorKind error_kind = XmlErrorKind::malformed;
        std::string error_message;
        std::size_t error_offset = 0;
        std::exception_ptr callback_exception;

        Impl(XmlHandler& handler_ref, XmlLimits limits_value)
            : handler(handler_ref), limits(limits_value)
        {
            if (limits.max_input_bytes == 0) {
                throw std::invalid_argument(
                    "XmlParser: max_input_bytes must be at least 1");
            }
            if (limits.max_depth == 0) {
                throw std::invalid_argument(
                    "XmlParser: max_depth must be at least 1");
            }
            parser = XML_ParserCreate(nullptr);
            if (parser == nullptr) {
                throw std::runtime_error(
                    "XmlParser: XML_ParserCreate failed");
            }
            XML_SetUserData(parser, this);
            if (XML_SetEncoding(parser, "UTF-8") == XML_STATUS_ERROR) {
                XML_ParserFree(parser);
                parser = nullptr;
                throw std::runtime_error(
                    "XmlParser: XML_SetEncoding failed");
            }
            XML_SetXmlDeclHandler(parser, &Impl::xml_decl_handler);
            XML_SetStartElementHandler(parser,
                                       &Impl::start_element_handler);
            XML_SetEndElementHandler(parser, &Impl::end_element_handler);
            XML_SetCharacterDataHandler(parser,
                                        &Impl::character_data_handler);
            XML_SetStartDoctypeDeclHandler(parser,
                                           &Impl::start_doctype_handler);
            XML_SetEntityDeclHandler(parser, &Impl::entity_decl_handler);
            XML_SetSkippedEntityHandler(parser,
                                        &Impl::skipped_entity_handler);
            XML_SetExternalEntityRefHandler(
                parser, &Impl::external_entity_handler);
            XML_SetExternalEntityRefHandlerArg(parser, this);
            XML_SetParamEntityParsing(parser, XML_PARAM_ENTITY_PARSING_NEVER);
#ifdef DQVN_EXPAT_HAS_REPARSE_DEFERRAL_API
            if (XML_SetReparseDeferralEnabled(parser, XML_FALSE)
                == XML_FALSE) {
                XML_ParserFree(parser);
                parser = nullptr;
                throw std::runtime_error(
                    "XmlParser: XML_SetReparseDeferralEnabled failed");
            }
#endif
            Log::debug() << "XmlParser: created max_input="
                         << limits.max_input_bytes << " max_depth="
                         << limits.max_depth << " max_elements="
                         << limits.max_elements << " max_attributes="
                         << limits.max_attributes << " max_text="
                         << limits.max_text_bytes;
        }

        ~Impl()
        {
            if (parser != nullptr) {
                XML_ParserFree(parser);
                parser = nullptr;
            }
        }

        void set_error(XmlErrorKind kind, std::string message,
                       std::size_t offset)
        {
            if (has_error || callback_exception != nullptr) {
                return;
            }
            has_error = true;
            error_kind = kind;
            error_message = std::move(message);
            error_offset = offset;
            Log::debug() << "XmlParser: " << xml_kind_name(error_kind) << ": "
                         << error_message << " (offset=" << error_offset
                         << ", depth=" << depth
                         << ", elements=" << element_count
                         << ", attributes=" << attribute_count << ")";
        }

        void abort_with(XmlErrorKind kind, std::string message,
                        std::size_t offset)
        {
            set_error(kind, std::move(message), offset);
            XML_StopParser(parser, XML_FALSE);
        }

        void abort_exception(std::exception_ptr exception)
        {
            if (!has_error && callback_exception == nullptr) {
                callback_exception = std::move(exception);
            }
            XML_StopParser(parser, XML_FALSE);
        }

        void validate_utf8(std::string_view input, std::size_t base_offset)
        {
            for (std::size_t i = 0; i < input.size(); ++i) {
                const unsigned char byte =
                    static_cast<unsigned char>(input[i]);
                if (utf8_pending_len == 0) {
                    if (byte <= 0x7F) {
                        if (!is_xml_char(byte)) {
                            throw XmlError(
                                XmlErrorKind::invalid_character,
                                "XML input contains a character not allowed by "
                                "XML 1.0",
                                base_offset + i);
                        }
                        continue;
                    }
                    if (byte >= 0xC2 && byte <= 0xDF) {
                        utf8_expected = 2;
                        utf8_second_lo = 0x80;
                        utf8_second_hi = 0xBF;
                    } else if (byte >= 0xE0 && byte <= 0xEF) {
                        utf8_expected = 3;
                        utf8_second_lo = byte == 0xE0 ? 0xA0 : 0x80;
                        utf8_second_hi = byte == 0xED ? 0x9F : 0xBF;
                    } else if (byte >= 0xF0 && byte <= 0xF4) {
                        utf8_expected = 4;
                        utf8_second_lo = byte == 0xF0 ? 0x90 : 0x80;
                        utf8_second_hi = byte == 0xF4 ? 0x8F : 0xBF;
                    } else {
                        throw XmlError(
                            XmlErrorKind::invalid_utf8,
                            "XML input is not valid UTF-8",
                            base_offset + i);
                    }
                    utf8_pending[0] = byte;
                    utf8_pending_len = 1;
                    continue;
                }

                if (utf8_pending_len == 1) {
                    if (byte < utf8_second_lo || byte > utf8_second_hi) {
                        throw XmlError(
                            XmlErrorKind::invalid_utf8,
                            "XML input is not valid UTF-8",
                            base_offset + i - 1);
                    }
                } else if ((byte & 0xC0) != 0x80) {
                    throw XmlError(
                        XmlErrorKind::invalid_utf8,
                        "XML input is not valid UTF-8",
                        base_offset + i - utf8_pending_len);
                }
                utf8_pending[utf8_pending_len++] = byte;
                if (utf8_pending_len != utf8_expected) {
                    continue;
                }

                uint32_t code_point = 0;
                if (utf8_pending_len == 2) {
                    code_point =
                        ((static_cast<uint32_t>(utf8_pending[0]) & 0x1FU)
                         << 6)
                        | (static_cast<uint32_t>(utf8_pending[1]) & 0x3FU);
                } else if (utf8_pending_len == 3) {
                    code_point =
                        ((static_cast<uint32_t>(utf8_pending[0]) & 0x0FU)
                         << 12)
                        | ((static_cast<uint32_t>(utf8_pending[1]) & 0x3FU)
                           << 6)
                        | (static_cast<uint32_t>(utf8_pending[2]) & 0x3FU);
                } else {
                    code_point =
                        ((static_cast<uint32_t>(utf8_pending[0]) & 0x07U)
                         << 18)
                        | ((static_cast<uint32_t>(utf8_pending[1]) & 0x3FU)
                           << 12)
                        | ((static_cast<uint32_t>(utf8_pending[2]) & 0x3FU)
                           << 6)
                        | (static_cast<uint32_t>(utf8_pending[3]) & 0x3FU);
                }
                const std::size_t start_offset =
                    base_offset + i + 1 - utf8_pending_len;
                utf8_pending_len = 0;
                utf8_expected = 0;
                if (!is_xml_char(code_point)) {
                    throw XmlError(
                        XmlErrorKind::invalid_character,
                        "XML input contains a character not allowed by XML 1.0",
                        start_offset);
                }
            }
        }

        void finish_utf8(std::size_t base_offset)
        {
            if (utf8_pending_len != 0) {
                throw XmlError(
                    XmlErrorKind::truncated,
                    "XML input ends inside a UTF-8 sequence",
                    base_offset - utf8_pending_len);
            }
        }

        void check_after_parse(int status)
        {
            if (callback_exception != nullptr) {
                std::exception_ptr exception = callback_exception;
                callback_exception = nullptr;
                failed = true;
                Log::debug() << "XmlParser: handler threw an exception (depth="
                             << depth << ")";
                std::rethrow_exception(exception);
            }
            if (has_error) {
                failed = true;
                throw XmlError(error_kind, error_message, error_offset);
            }
            if (status == XML_STATUS_ERROR) {
                failed = true;
                const XmlError error = make_expat_error(XML_GetErrorCode(parser));
                Log::debug() << "XmlParser: " << xml_kind_name(error.kind())
                             << ": " << error.what() << " (offset="
                             << error.offset() << ", depth=" << depth
                             << ", elements=" << element_count
                             << ", attributes=" << attribute_count << ")";
                throw error;
            }
        }

        XmlError make_expat_error(XML_Error code) const
        {
            XmlErrorKind kind = XmlErrorKind::malformed;
            switch (code) {
            case XML_ERROR_NO_ELEMENTS:
            case XML_ERROR_UNCLOSED_TOKEN:
            case XML_ERROR_PARTIAL_CHAR:
            case XML_ERROR_UNCLOSED_CDATA_SECTION:
                kind = XmlErrorKind::truncated;
                break;
            case XML_ERROR_UNKNOWN_ENCODING:
            case XML_ERROR_INCORRECT_ENCODING:
                kind = XmlErrorKind::unsupported_encoding;
                break;
            case XML_ERROR_UNDEFINED_ENTITY:
            case XML_ERROR_RECURSIVE_ENTITY_REF:
            case XML_ERROR_BINARY_ENTITY_REF:
            case XML_ERROR_ATTRIBUTE_EXTERNAL_ENTITY_REF:
            case XML_ERROR_PARAM_ENTITY_REF:
            case XML_ERROR_ASYNC_ENTITY:
            case XML_ERROR_ENTITY_DECLARED_IN_PE:
            case XML_ERROR_EXTERNAL_ENTITY_HANDLING:
#if defined(XML_MAJOR_VERSION) \
    && ((XML_MAJOR_VERSION > 2) \
        || (XML_MAJOR_VERSION == 2 && XML_MINOR_VERSION >= 4))
            case XML_ERROR_AMPLIFICATION_LIMIT_BREACH:
#endif
                kind = XmlErrorKind::entity_forbidden;
                break;
            case XML_ERROR_BAD_CHAR_REF:
                kind = XmlErrorKind::invalid_character;
                break;
            default:
                kind = XmlErrorKind::malformed;
                break;
            }
            const char* error_text = XML_ErrorString(code);
            std::string message = "XML parse error: ";
            message += error_text != nullptr ? error_text : "unknown error";
            message += expat_position(parser);
            return XmlError(kind, message, expat_byte_index(parser));
        }

        void handle_xml_decl(const XML_Char* version,
                             const XML_Char* encoding)
        {
            if (version == nullptr || std::strcmp(version, "1.0") != 0) {
                abort_with(XmlErrorKind::unsupported_version,
                           "XML declaration version other than 1.0 is not "
                           "supported",
                           expat_byte_index(parser));
                return;
            }
            if (encoding != nullptr
                && !equals_ascii_ci(encoding, "utf-8")) {
                abort_with(XmlErrorKind::unsupported_encoding,
                           "XML declaration encoding other than UTF-8 is not "
                           "supported",
                           expat_byte_index(parser));
            }
        }

        void handle_start_element(const XML_Char* name,
                                  const XML_Char** atts)
        {
            if (depth >= limits.max_depth) {
                abort_with(XmlErrorKind::depth_exceeded,
                           limit_message("XML element nesting depth",
                                         limits.max_depth),
                           expat_byte_index(parser));
                return;
            }
            if (element_count >= limits.max_elements) {
                abort_with(XmlErrorKind::element_count_exceeded,
                           limit_message("XML element count",
                                         limits.max_elements),
                           expat_byte_index(parser));
                return;
            }
            const std::size_t name_len = std::strlen(name);
            if (name_len > limits.max_name_bytes) {
                abort_with(XmlErrorKind::name_size_exceeded,
                           limit_message("XML element name length",
                                         limits.max_name_bytes),
                           expat_byte_index(parser));
                return;
            }

            std::vector<XmlAttribute> attributes;
            if (atts != nullptr) {
                std::size_t per_element = 0;
                std::size_t attribute_bytes = 0;
                for (std::size_t i = 0; atts[i] != nullptr; i += 2) {
                    const char* const attr_name = atts[i];
                    const char* const attr_value = atts[i + 1];
                    if (attr_value == nullptr) {
                        abort_with(XmlErrorKind::malformed,
                                   "XML attribute has no value",
                                   expat_byte_index(parser));
                        return;
                    }
                    if (per_element >= limits.max_attributes_per_element) {
                        abort_with(
                            XmlErrorKind::attribute_count_exceeded,
                            limit_message(
                                "attributes on one element",
                                limits.max_attributes_per_element),
                            expat_byte_index(parser));
                        return;
                    }
                    if (attribute_count >= limits.max_attributes) {
                        abort_with(XmlErrorKind::attribute_count_exceeded,
                                   limit_message("XML attribute count",
                                                 limits.max_attributes),
                                   expat_byte_index(parser));
                        return;
                    }
                    ++per_element;
                    ++attribute_count;
                    const std::size_t attr_name_len = std::strlen(attr_name);
                    const std::size_t attr_value_len =
                        std::strlen(attr_value);
                    if (attr_name_len > limits.max_name_bytes) {
                        abort_with(XmlErrorKind::name_size_exceeded,
                                   limit_message("XML attribute name length",
                                                 limits.max_name_bytes),
                                   expat_byte_index(parser));
                        return;
                    }
                    if (attr_value_len > limits.max_attribute_value_bytes) {
                        abort_with(
                            XmlErrorKind::attribute_size_exceeded,
                            limit_message("XML attribute value length",
                                          limits.max_attribute_value_bytes),
                            expat_byte_index(parser));
                        return;
                    }
                    if (attribute_bytes > limits.max_attribute_bytes
                        || attr_name_len
                               > limits.max_attribute_bytes - attribute_bytes
                        || attr_value_len
                               > limits.max_attribute_bytes
                                     - attribute_bytes - attr_name_len) {
                        abort_with(XmlErrorKind::attribute_size_exceeded,
                                   limit_message("XML attribute bytes",
                                                 limits.max_attribute_bytes),
                                   expat_byte_index(parser));
                        return;
                    }
                    attribute_bytes += attr_name_len + attr_value_len;
                    attributes.push_back(XmlAttribute{
                        std::string_view(attr_name, attr_name_len),
                        std::string_view(attr_value, attr_value_len)});
                }
            }

            ++depth;
            ++element_count;
            text_run_bytes = 0;
            handler.on_start_element(
                std::string_view(name, name_len), attributes);
        }

        void handle_end_element(const XML_Char* name)
        {
            if (depth == 0) {
                abort_with(XmlErrorKind::malformed,
                           "XML end element with no open element",
                           expat_byte_index(parser));
                return;
            }
            --depth;
            text_run_bytes = 0;
            handler.on_end_element(std::string_view(name));
        }

        void handle_character_data(const XML_Char* text, int length)
        {
            if (length < 0) {
                abort_with(XmlErrorKind::malformed,
                           "XML character data with negative length",
                           expat_byte_index(parser));
                return;
            }
            if (length == 0) {
                return;
            }
            const std::size_t count = static_cast<std::size_t>(length);
            if (text_run_bytes > limits.max_text_bytes
                || count > limits.max_text_bytes - text_run_bytes) {
                abort_with(XmlErrorKind::text_size_exceeded,
                           limit_message("XML character data run length",
                                         limits.max_text_bytes),
                           expat_byte_index(parser));
                return;
            }
            text_run_bytes += count;
            handler.on_text(std::string_view(text, count));
        }

        static void XMLCALL
        xml_decl_handler(void* user_data, const XML_Char* version,
                         const XML_Char* encoding, int /*standalone*/)
        {
            Impl* const impl = static_cast<Impl*>(user_data);
            try {
                impl->handle_xml_decl(version, encoding);
            } catch (...) {
                impl->abort_exception(std::current_exception());
            }
        }

        static void XMLCALL
        start_element_handler(void* user_data, const XML_Char* name,
                              const XML_Char** atts)
        {
            Impl* const impl = static_cast<Impl*>(user_data);
            try {
                impl->handle_start_element(name, atts);
            } catch (...) {
                impl->abort_exception(std::current_exception());
            }
        }

        static void XMLCALL
        end_element_handler(void* user_data, const XML_Char* name)
        {
            Impl* const impl = static_cast<Impl*>(user_data);
            try {
                impl->handle_end_element(name);
            } catch (...) {
                impl->abort_exception(std::current_exception());
            }
        }

        static void XMLCALL
        character_data_handler(void* user_data, const XML_Char* text,
                               int length)
        {
            Impl* const impl = static_cast<Impl*>(user_data);
            try {
                impl->handle_character_data(text, length);
            } catch (...) {
                impl->abort_exception(std::current_exception());
            }
        }

        static void XMLCALL
        start_doctype_handler(void* user_data, const XML_Char* /*name*/,
                              const XML_Char* /*system_id*/,
                              const XML_Char* /*public_id*/,
                              int /*has_internal_subset*/)
        {
            Impl* const impl = static_cast<Impl*>(user_data);
            try {
                impl->abort_with(XmlErrorKind::doctype_forbidden,
                                 "XML DOCTYPE/DTD declarations are not allowed",
                                 expat_byte_index(impl->parser));
            } catch (...) {
                impl->abort_exception(std::current_exception());
            }
        }

        static void XMLCALL
        entity_decl_handler(void* user_data, const XML_Char* /*entity_name*/,
                            int /*is_parameter_entity*/,
                            const XML_Char* /*value*/,
                            int /*value_length*/,
                            const XML_Char* /*base*/,
                            const XML_Char* /*system_id*/,
                            const XML_Char* /*public_id*/,
                            const XML_Char* /*notation_name*/)
        {
            Impl* const impl = static_cast<Impl*>(user_data);
            try {
                impl->abort_with(XmlErrorKind::entity_forbidden,
                                 "XML entity declarations are not allowed",
                                 expat_byte_index(impl->parser));
            } catch (...) {
                impl->abort_exception(std::current_exception());
            }
        }

        static void XMLCALL
        skipped_entity_handler(void* user_data, const XML_Char* /*entity_name*/,
                               int /*is_parameter_entity*/)
        {
            Impl* const impl = static_cast<Impl*>(user_data);
            try {
                impl->abort_with(XmlErrorKind::entity_forbidden,
                                 "XML entity references are not allowed",
                                 expat_byte_index(impl->parser));
            } catch (...) {
                impl->abort_exception(std::current_exception());
            }
        }

        static int XMLCALL
        external_entity_handler(XML_Parser parser_arg,
                                const XML_Char* /*context*/,
                                const XML_Char* /*base*/,
                                const XML_Char* /*system_id*/,
                                const XML_Char* /*public_id*/)
        {
            // XML_SetExternalEntityRefHandlerArg() installs `this` in place
            // of the parser argument for this callback.
            Impl* const impl = static_cast<Impl*>(
                reinterpret_cast<void*>(parser_arg));
            if (impl != nullptr) {
                impl->set_error(
                    XmlErrorKind::entity_forbidden,
                    "XML external entity references are not allowed",
                    expat_byte_index(impl->parser));
            }
            return XML_STATUS_ERROR;
        }
    };

    XmlParser::XmlParser(XmlHandler& handler, XmlLimits limits)
        : impl_(std::make_unique<Impl>(handler, limits))
    {
    }

    XmlParser::~XmlParser() = default;

    void
    XmlParser::feed(std::string_view input)
    {
        Impl& state = *impl_;
        if (state.finished) {
            throw std::logic_error("XmlParser::feed called after finish()");
        }
        if (state.failed) {
            throw std::logic_error("XmlParser::feed called after an error");
        }
        if (input.size() > state.limits.max_input_bytes - state.input_bytes) {
            state.failed = true;
            const XmlError error(
                XmlErrorKind::input_size_exceeded,
                limit_message("XML input size",
                              state.limits.max_input_bytes),
                state.input_bytes);
            Log::debug() << "XmlParser: "
                         << xml_kind_name(error.kind()) << ": " << error.what()
                         << " (offset=" << error.offset() << ", depth="
                         << state.depth << ", elements=" << state.element_count
                         << ", attributes=" << state.attribute_count << ")";
            throw error;
        }
        if (input.empty()) {
            return;
        }

        const std::size_t base_offset = state.input_bytes;
        try {
            state.validate_utf8(input, base_offset);
        } catch (const XmlError& error) {
            state.failed = true;
            Log::debug() << "XmlParser: " << xml_kind_name(error.kind()) << ": "
                         << error.what() << " (offset=" << error.offset()
                         << ", depth=" << state.depth << ", elements="
                         << state.element_count << ", attributes="
                         << state.attribute_count << ")";
            throw;
        } catch (...) {
            state.failed = true;
            throw;
        }
        state.input_bytes += input.size();

        std::size_t offset = 0;
        const std::size_t max_piece =
            static_cast<std::size_t>(std::numeric_limits<int>::max());
        while (offset < input.size()) {
            const std::size_t piece =
                std::min(input.size() - offset, max_piece);
            const int status = XML_Parse(
                state.parser, input.data() + offset,
                static_cast<int>(piece), XML_FALSE);
            offset += piece;
            state.check_after_parse(status);
        }
    }

    void
    XmlParser::finish()
    {
        Impl& state = *impl_;
        if (state.finished) {
            throw std::logic_error("XmlParser::finish called twice");
        }
        if (state.failed) {
            throw std::logic_error(
                "XmlParser::finish called after an error");
        }
        try {
            state.finish_utf8(state.input_bytes);
        } catch (const XmlError& error) {
            state.failed = true;
            Log::debug() << "XmlParser: " << xml_kind_name(error.kind()) << ": "
                         << error.what() << " (offset=" << error.offset()
                         << ", depth=" << state.depth << ", elements="
                         << state.element_count << ", attributes="
                         << state.attribute_count << ")";
            throw;
        } catch (...) {
            state.failed = true;
            throw;
        }
        const int status = XML_Parse(state.parser, "", 0, XML_TRUE);
        state.check_after_parse(status);
        state.finished = true;
        Log::debug() << "XmlParser: finished input_bytes="
                     << state.input_bytes << " elements="
                     << state.element_count << " attributes="
                     << state.attribute_count;
    }

    bool
    XmlParser::finished() const noexcept
    {
        return impl_->finished;
    }

    std::size_t
    XmlParser::input_bytes() const noexcept
    {
        return impl_->input_bytes;
    }

    const XmlLimits&
    XmlParser::limits() const noexcept
    {
        return impl_->limits;
    }
}
