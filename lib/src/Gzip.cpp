// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Gzip.h"

#include "Log.h"

#include <zlib.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace dqvn
{
    namespace
    {
        constexpr std::size_t kOutputBufferBytes = 64 * 1024;

        const char*
        gzip_kind_name(GzipErrorKind kind)
        {
            switch (kind) {
            case GzipErrorKind::malformed:
                return "malformed";
            case GzipErrorKind::truncated:
                return "truncated";
            case GzipErrorKind::input_limit:
                return "input_limit";
            case GzipErrorKind::output_limit:
                return "output_limit";
            case GzipErrorKind::expansion_limit:
                return "expansion_limit";
            }
            return "unknown";
        }

        std::string
        gzip_detail(int ret, const z_stream& stream)
        {
            std::string message = "zlib: ";
            const char* const code = zError(ret);
            message += (code != nullptr ? code : "unknown error");
            if (stream.msg != nullptr) {
                message += " (";
                message += stream.msg;
                message += ")";
            }
            return message;
        }
    }

    GzipError::GzipError(GzipErrorKind kind, const std::string& message)
        : std::runtime_error(message), kind_(kind)
    {
    }

    GzipErrorKind
    GzipError::kind() const noexcept
    {
        return kind_;
    }

    struct GzipDecoder::Impl
    {
        GzipLimits limits;
        z_stream stream{};
        bool initialized = false;
        bool finished = false;
        bool failed = false;
        bool member_complete = false;
        bool pending_output = false;
        std::size_t input_bytes = 0;
        std::size_t consumed_bytes = 0;
        std::size_t output_bytes = 0;
        char buffer[kOutputBufferBytes];

        [[noreturn]] void fail(GzipErrorKind kind, const std::string& message)
        {
            failed = true;
            Log::debug() << "GzipDecoder: " << gzip_kind_name(kind) << ": "
                         << message << " (input_bytes=" << input_bytes
                         << ", consumed_bytes=" << consumed_bytes
                         << ", output_bytes=" << output_bytes << ")";
            throw GzipError(kind, message);
        }
    };

    GzipDecoder::GzipDecoder(GzipLimits limits)
        : impl_(std::make_unique<Impl>())
    {
        if (limits.max_input_bytes == 0) {
            throw std::invalid_argument(
                "GzipDecoder: max_input_bytes must be at least 1");
        }
        if (limits.max_expansion_ratio == 0) {
            throw std::invalid_argument(
                "GzipDecoder: max_expansion_ratio must be at least 1");
        }
        impl_->limits = limits;
        std::memset(&impl_->stream, 0, sizeof(impl_->stream));
        // MAX_WBITS + 16 selects the gzip container (windowBits 15) and makes
        // zlib accept gzip framing only, never raw deflate or zlib streams.
        const int ret = inflateInit2(&impl_->stream, MAX_WBITS + 16);
        if (ret != Z_OK) {
            throw std::runtime_error(
                "GzipDecoder: inflateInit2 failed: "
                + gzip_detail(ret, impl_->stream));
        }
        impl_->initialized = true;
        Log::debug() << "GzipDecoder: created max_input="
                     << limits.max_input_bytes << " max_output="
                     << limits.max_output_bytes << " max_expansion_ratio="
                     << limits.max_expansion_ratio;
    }

    GzipDecoder::~GzipDecoder()
    {
        if (impl_ != nullptr && impl_->initialized) {
            inflateEnd(&impl_->stream);
            impl_->initialized = false;
        }
    }

    void
    GzipDecoder::feed(std::string_view input, const GzipSink& sink)
    {
        Impl& state = *impl_;
        if (state.finished) {
            throw std::logic_error(
                "GzipDecoder::feed called after finish()");
        }
        if (state.failed) {
            throw std::logic_error(
                "GzipDecoder::feed called after an error");
        }
        if (!sink) {
            throw std::invalid_argument("GzipDecoder::feed: sink is empty");
        }
        if (input.size() > state.limits.max_input_bytes - state.input_bytes) {
            state.fail(
                GzipErrorKind::input_limit,
                "gzip input exceeds maximum of "
                    + std::to_string(state.limits.max_input_bytes) + " bytes");
        }
        state.input_bytes += input.size();
        if (input.empty()) {
            return;
        }

        const unsigned char* in =
            reinterpret_cast<const unsigned char*>(input.data());
        std::size_t in_left = input.size();
        while (true) {
            if (state.member_complete) {
                if (in_left == 0) {
                    break;
                }
                const int reset_ret =
                    inflateReset2(&state.stream, MAX_WBITS + 16);
                if (reset_ret != Z_OK) {
                    state.fail(
                        GzipErrorKind::malformed,
                        "gzip decoder reset failed: "
                            + gzip_detail(reset_ret, state.stream));
                }
                state.member_complete = false;
            }
            if (in_left == 0 && !state.pending_output) {
                break;
            }

            const std::size_t chunk = std::min(
                in_left,
                static_cast<std::size_t>(std::numeric_limits<uInt>::max()));
            state.stream.next_in = const_cast<Bytef*>(in);
            state.stream.avail_in = static_cast<uInt>(chunk);
            state.stream.next_out =
                reinterpret_cast<Bytef*>(state.buffer);
            state.stream.avail_out = static_cast<uInt>(sizeof(state.buffer));

            const int ret = inflate(&state.stream, Z_NO_FLUSH);
            const std::size_t consumed =
                chunk - static_cast<std::size_t>(state.stream.avail_in);
            in += consumed;
            in_left -= consumed;
            state.consumed_bytes += consumed;

            const std::size_t produced =
                sizeof(state.buffer)
                - static_cast<std::size_t>(state.stream.avail_out);
            if (state.output_bytes > state.limits.max_output_bytes
                || produced > state.limits.max_output_bytes - state.output_bytes) {
                state.fail(
                    GzipErrorKind::output_limit,
                    "gzip output exceeds maximum of "
                        + std::to_string(state.limits.max_output_bytes)
                        + " bytes");
            }
            state.output_bytes += produced;

            const std::size_t ratio = state.limits.max_expansion_ratio;
            bool ratio_exceeded = false;
            if (state.consumed_bytes == 0) {
                ratio_exceeded = state.output_bytes > 0;
            } else if (state.consumed_bytes <= state.limits.max_output_bytes / ratio) {
                ratio_exceeded = state.output_bytes > state.consumed_bytes * ratio;
            }
            if (ratio_exceeded) {
                state.fail(
                    GzipErrorKind::expansion_limit,
                    "gzip expansion ratio exceeds maximum of "
                        + std::to_string(ratio)
                        + " output bytes per input byte");
            }

            if (produced > 0) {
                try {
                    sink(std::string_view(state.buffer, produced));
                } catch (...) {
                    state.failed = true;
                    Log::debug() << "GzipDecoder: sink threw an exception";
                    throw;
                }
            }

            if (ret == Z_STREAM_END) {
                state.member_complete = true;
                state.pending_output = false;
                continue;
            }
            if (ret == Z_OK) {
                state.pending_output = state.stream.avail_out == 0;
                if (state.stream.avail_in == 0 && in_left == 0
                    && !state.pending_output) {
                    break;
                }
                continue;
            }
            if (ret == Z_BUF_ERROR) {
                if (state.stream.avail_in == 0 && in_left == 0) {
                    state.pending_output = false;
                    break;
                }
                state.fail(
                    GzipErrorKind::malformed,
                    "gzip stream stalled: "
                        + gzip_detail(ret, state.stream));
            }
            state.fail(
                GzipErrorKind::malformed,
                "gzip decompression failed: "
                    + gzip_detail(ret, state.stream));
        }
    }

    void
    GzipDecoder::finish()
    {
        Impl& state = *impl_;
        if (state.finished) {
            throw std::logic_error(
                "GzipDecoder::finish called twice");
        }
        if (state.failed) {
            throw std::logic_error(
                "GzipDecoder::finish called after an error");
        }
        if (!state.member_complete) {
            state.fail(
                GzipErrorKind::truncated,
                state.input_bytes == 0
                    ? "gzip input is empty"
                    : "gzip stream is truncated");
        }
        state.finished = true;
        Log::debug() << "GzipDecoder: finished input_bytes="
                     << state.input_bytes << " consumed_bytes="
                     << state.consumed_bytes << " output_bytes="
                     << state.output_bytes;
    }

    bool
    GzipDecoder::finished() const noexcept
    {
        return impl_->finished;
    }

    std::size_t
    GzipDecoder::input_bytes() const noexcept
    {
        return impl_->input_bytes;
    }

    std::size_t
    GzipDecoder::output_bytes() const noexcept
    {
        return impl_->output_bytes;
    }

    const GzipLimits&
    GzipDecoder::limits() const noexcept
    {
        return impl_->limits;
    }

    std::string
    gunzip_bounded(std::string_view input, const GzipLimits& limits)
    {
        // Small helper sink appending to one owned string; a named functor
        // instead of a capturing lambda keeps call stacks debuggable.
        class AppendSink
        {
        public:
            explicit AppendSink(std::string& output) : output_(output) {}

            void operator()(std::string_view chunk) const
            {
                output_.append(chunk.data(), chunk.size());
            }

        private:
            std::string& output_;
        };

        GzipDecoder decoder(limits);
        std::string output;
        const GzipSink sink = AppendSink(output);
        decoder.feed(input, sink);
        decoder.finish();
        return output;
    }
}
