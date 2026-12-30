// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Bounded, streaming gzip decompression for untrusted input (gh issue #140,
// DQ40).  The decoder inflates one or more concatenated gzip members and
// delivers decompressed bytes to a sink incrementally, without ever holding
// the whole output in memory.  Every stream is bounded three ways: compressed
// input bytes, decompressed output bytes, and the output/consumed-input
// expansion ratio, so a decompression bomb is rejected before it can consume
// unbounded memory or CPU.  Truncated streams, corrupt deflate data, bad CRCs,
// non-gzip input and trailing garbage are all rejected with GzipError.
//
// This is infrastructure only: the .tbk importer (T73) and any other consumer
// chain the decompressed chunks directly into the bounded XML parser.

#ifndef DQVN_GZIP_H
#define DQVN_GZIP_H

#include <cstddef>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace dqvn
{
    // Why gzip decompression failed.  Limits and format failures are kept
    // distinct so a caller can map them to a user-facing diagnostic.
    enum class GzipErrorKind
    {
        malformed,       // not gzip, corrupt deflate data, bad CRC/size, or trailing garbage
        truncated,       // input ended before the gzip end-of-stream marker
        input_limit,     // compressed input exceeded GzipLimits::max_input_bytes
        output_limit,    // decompressed output exceeded GzipLimits::max_output_bytes
        expansion_limit, // output/consumed-input ratio exceeded max_expansion_ratio
    };

    class GzipError : public std::runtime_error
    {
    public:
        GzipError(GzipErrorKind kind, const std::string& message);

        GzipErrorKind kind() const noexcept;

    private:
        GzipErrorKind kind_;
    };

    // Limits applied to one GzipDecoder or gunzip_bounded() call.  Defaults
    // are small enough to contain a decompression bomb while covering LoTW
    // CRL responses and .tbk configuration backups.
    struct GzipLimits
    {
        // Maximum compressed bytes accepted by feed().  Input past this bound
        // is rejected before zlib sees it.
        std::size_t max_input_bytes = 4 * 1024 * 1024;

        // Maximum decompressed bytes delivered to the sink.
        std::size_t max_output_bytes = 16 * 1024 * 1024;

        // Maximum decompressed bytes per compressed byte consumed by zlib,
        // computed cumulatively over the stream.  Must be at least 1.  A
        // typical .tbk backup expands well under 100x; a gzip bomb compressing
        // megabytes into a few kilobytes is rejected long before its output
        // cap is reached.
        std::size_t max_expansion_ratio = 100;
    };

    // Receives decompressed bytes.  The string_view is valid only for the
    // duration of the call; copy it if it must outlive the callback.
    using GzipSink = std::function<void(std::string_view)>;

    // Streaming gzip (RFC 1952) decompressor.  Feed compressed bytes with
    // feed() and call finish() once at end of input.  Concatenated gzip
    // members are decompressed in order; any other trailing bytes after a
    // completed member are rejected as malformed.  The decoder is not
    // reusable after an error or after finish().
    //
    // Throws GzipError for malformed, truncated or over-limit input, and
    // lets an exception thrown by the sink propagate unchanged.  Misuse
    // (feed after finish, finish twice, using a decoder after an error, or
    // an empty sink) throws std::logic_error or std::invalid_argument.
    class GzipDecoder
    {
    public:
        explicit GzipDecoder(GzipLimits limits = GzipLimits{});
        ~GzipDecoder();

        GzipDecoder(const GzipDecoder&) = delete;
        GzipDecoder& operator=(const GzipDecoder&) = delete;
        GzipDecoder(GzipDecoder&&) = delete;
        GzipDecoder& operator=(GzipDecoder&&) = delete;

        // Decompress `input`, delivering any produced bytes to `sink`.
        void feed(std::string_view input, const GzipSink& sink);

        // Verify that the input ended on a complete gzip member and release
        // the stream.  Throws GzipError(truncated) if the stream was empty or
        // incomplete.
        void finish();

        bool finished() const noexcept;
        std::size_t input_bytes() const noexcept;
        std::size_t output_bytes() const noexcept;
        const GzipLimits& limits() const noexcept;

    private:
        struct Impl;
        std::unique_ptr<Impl> impl_;
    };

    // Decompress all of `input` into a string, with the same bounds and
    // errors as GzipDecoder.  Convenience wrapper for small inputs such as
    // test fixtures and one-shot parsing; the string is bounded by
    // limits.max_output_bytes.
    std::string gunzip_bounded(std::string_view input,
                               const GzipLimits& limits = GzipLimits{});
}

#endif
