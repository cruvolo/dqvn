// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Bounded, streaming XML parser for untrusted input (gh issue #140, DQ40).
// Expat does the parsing, but callers never see expat handlers: this wrapper
// exposes a small strict SAX-style event interface with explicit bounds.
//
// Security contract:
//  * Input must be strict UTF-8 (RFC 3629) containing only characters allowed
//    by XML 1.0 (production 2 "Char").  Invalid sequences, overlong forms,
//    surrogate halves, code points above U+10FFFF, NUL, forbidden C0 controls
//    and U+FFFE/U+FFFF are rejected as the bytes arrive, including when a
//    multi-byte sequence is split across feed() calls.
//  * Only an XML 1.0 declaration is accepted, and its encoding, if present,
//    must be UTF-8.  No other input encoding is converted or accepted.
//  * DOCTYPE/DTD declarations, entity declarations and external entities are
//    rejected outright.  Only the XML predefined entities and numeric
//    character references are interpreted (by expat), so entity-expansion
//    attacks cannot start.
//  * Limits bound raw input bytes, element nesting depth (the recursion
//    bound for any recursive consumer), element and attribute counts, name,
//    attribute and text lengths.  Exceeding any bound is an XmlError.
//  * The parse is streaming: feed() accepts arbitrary chunks (down to one
//    byte) and emits callbacks incrementally; it never retains the document
//    or accumulates unbounded text.  Text callbacks may be split at arbitrary
//    chunk or entity boundaries, but the sum of consecutive character data
//    in one run is bounded by max_text_bytes.
//
// Malformed, truncated or over-limit input fails with XmlError carrying a
// typed XmlErrorKind.  Comments and processing instructions are ignored (the
// XML declaration is validated separately); their bytes still count toward
// max_input_bytes.  Callback exceptions propagate unchanged after stopping
// the parse.

#ifndef DQVN_XMLPARSER_H
#define DQVN_XMLPARSER_H

#include <cstddef>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace dqvn
{
    // Why XML parsing failed.  Format, encoding and limit failures are kept
    // distinct so consumers can give useful diagnostics and tests can assert
    // the exact class of rejection.
    enum class XmlErrorKind
    {
        malformed,             // not well-formed XML
        truncated,             // input ended before the document was complete
        invalid_utf8,          // byte sequence is not valid RFC 3629 UTF-8
        invalid_character,     // code point or byte not allowed by XML 1.0
        doctype_forbidden,     // DOCTYPE/DTD declaration rejected
        entity_forbidden,      // entity declaration/reference rejected
        unsupported_encoding,  // XML declaration encoding other than UTF-8
        unsupported_version,   // XML declaration version other than 1.0
        depth_exceeded,        // element nesting exceeds max_depth
        input_size_exceeded,   // raw input bytes exceed max_input_bytes
        element_count_exceeded,
        attribute_count_exceeded,
        attribute_size_exceeded,
        text_size_exceeded,
        name_size_exceeded,
    };

    class XmlError : public std::runtime_error
    {
    public:
        // `offset` is the zero-based input byte offset where the failure was
        // detected, or 0 when expat did not report a usable position.
        XmlError(XmlErrorKind kind, const std::string& message,
                 std::size_t offset = 0);

        XmlErrorKind kind() const noexcept;
        std::size_t offset() const noexcept;

    private:
        XmlErrorKind kind_;
        std::size_t offset_;
    };

    // Limits applied to one XmlParser.  A limit of zero for a count or length
    // field means nothing of that kind is permitted (for example
    // max_text_bytes == 0 rejects any character data).  max_input_bytes and
    // max_depth must be at least 1.
    struct XmlLimits
    {
        // Raw XML input bytes accepted by feed().
        std::size_t max_input_bytes = 4 * 1024 * 1024;

        // Maximum simultaneously open elements; the root element is depth 1.
        // This is also the recursion limit for consumers that walk their own
        // structure recursively.
        std::size_t max_depth = 64;

        // Token limits over the whole document.
        std::size_t max_elements = 100000;
        std::size_t max_attributes = 100000;

        // Per-element attribute count limit.
        std::size_t max_attributes_per_element = 64;

        // Maximum UTF-8 bytes in any element or attribute name.
        std::size_t max_name_bytes = 256;

        // Maximum UTF-8 bytes in a single attribute value.
        std::size_t max_attribute_value_bytes = 16 * 1024;

        // Maximum total UTF-8 bytes (names plus values) of all attributes on
        // one element.
        std::size_t max_attribute_bytes = 64 * 1024;

        // Maximum UTF-8 bytes of consecutive character data without an
        // intervening start or end element, accumulated across expat calls
        // and feed() chunks.
        std::size_t max_text_bytes = 1024 * 1024;
    };

    // One expanded attribute of a start tag.  The views point into expat's
    // internal buffers and are valid only for the duration of the
    // on_start_element callback.
    struct XmlAttribute
    {
        std::string_view name;
        std::string_view value;
    };

    // Caller-implemented event receiver.  All views are valid only during the
    // callback; copy anything that must outlive it.  The default methods do
    // nothing, so a consumer overrides only the events it needs.
    class XmlHandler
    {
    public:
        virtual ~XmlHandler() = default;

        virtual void on_start_element(
            std::string_view name,
            const std::vector<XmlAttribute>& attributes);
        virtual void on_end_element(std::string_view name);
        virtual void on_text(std::string_view text);
    };

    // Streaming bounded XML parser.  Construct with the handler that will
    // receive events, feed input chunks with feed(), then call finish() once
    // at end of input.  The handler must outlive the parser.
    //
    // Throws XmlError for malformed, truncated, forbidden or over-limit
    // input.  Exceptions thrown by handler callbacks propagate unchanged.
    // Misuse (feed after finish, finish twice, or use after an error) throws
    // std::logic_error.
    class XmlParser
    {
    public:
        XmlParser(XmlHandler& handler, XmlLimits limits = XmlLimits{});
        ~XmlParser();

        XmlParser(const XmlParser&) = delete;
        XmlParser& operator=(const XmlParser&) = delete;
        XmlParser(XmlParser&&) = delete;
        XmlParser& operator=(XmlParser&&) = delete;

        // Parse another chunk of input, delivering events to the handler.
        void feed(std::string_view input);

        // Complete the document.  Throws XmlError(truncated) if the document
        // is empty, incomplete, or ends inside a UTF-8 sequence or markup
        // construct.
        void finish();

        bool finished() const noexcept;
        std::size_t input_bytes() const noexcept;
        const XmlLimits& limits() const noexcept;

    private:
        struct Impl;
        std::unique_ptr<Impl> impl_;
    };
}

#endif
