// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the bounded gzip decoder (Gzip.h) and bounded streaming XML
// parser (XmlParser.h), added for gh issue #140 / DQ40.  The gzip tests build
// real gzip streams with zlib and exercise valid, concatenated, empty,
// truncated, corrupt, trailing-garbage, output-cap, expansion-ratio and
// input-cap cases.  The XML tests exercise valid LoTW-shaped documents,
// byte-at-a-time streaming (including split UTF-8 and BOM), malformed and
// truncated input, DTD/entity rejection, strict UTF-8 and XML 1.0 character
// validation, declaration encoding/version checks, and every configured bound.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <zlib.h>

#include "Gzip.h"
#include "XmlParser.h"

#include <cppunit/extensions/HelperMacros.h>

namespace
{
    std::string
    bytes(std::initializer_list<unsigned int> values)
    {
        std::string out;
        out.reserve(values.size());
        for (unsigned int value : values)
            out.push_back(static_cast<char>(value));
        return out;
    }

    std::string
    gzip_compress(const std::string& input, int level = Z_BEST_COMPRESSION)
    {
        z_stream stream{};
        int ret = deflateInit2(&stream, level, Z_DEFLATED, MAX_WBITS + 16, 8,
                               Z_DEFAULT_STRATEGY);
        if (ret != Z_OK)
            throw std::runtime_error("deflateInit2 failed");

        stream.next_in = const_cast<Bytef*>(
            reinterpret_cast<const Bytef*>(input.data()));
        stream.avail_in = static_cast<uInt>(input.size());
        std::string output;
        char buffer[4096];
        do {
            stream.next_out = reinterpret_cast<Bytef*>(buffer);
            stream.avail_out = static_cast<uInt>(sizeof(buffer));
            ret = deflate(&stream, Z_FINISH);
            if (ret != Z_OK && ret != Z_STREAM_END) {
                deflateEnd(&stream);
                throw std::runtime_error("deflate failed");
            }
            output.append(buffer,
                          sizeof(buffer)
                              - static_cast<std::size_t>(stream.avail_out));
        } while (ret != Z_STREAM_END);
        deflateEnd(&stream);
        return output;
    }

    // A zlib-wrapped stream (not gzip) to verify the decoder accepts gzip
    // framing only.
    std::string
    zlib_compress(const std::string& input)
    {
        uLongf bound = compressBound(static_cast<uLong>(input.size()));
        std::string output(static_cast<std::size_t>(bound), '\0');
        uLongf length = bound;
        const int ret = compress2(
            reinterpret_cast<Bytef*>(output.data()), &length,
            reinterpret_cast<const Bytef*>(input.data()),
            static_cast<uLong>(input.size()), Z_BEST_COMPRESSION);
        if (ret != Z_OK)
            throw std::runtime_error("compress2 failed");
        output.resize(static_cast<std::size_t>(length));
        return output;
    }

    // Stores it output in a caller-owned string.  The sink is copied when
    // converted to dqvn::GzipSink, so it must hold a reference-like pointer
    // rather than owning the destination itself.
    class CollectSink
    {
    public:
        explicit CollectSink(std::string& output) : output_(&output)
        {
        }

        void operator()(std::string_view chunk) const
        {
            output_->append(chunk.data(), chunk.size());
        }

    private:
        std::string* output_;
    };

    class ThrowingGzipSink
    {
    public:
        void operator()(std::string_view /*chunk*/) const
        {
            throw std::runtime_error("gzip sink boom");
        }
    };

    // Returns std::nullopt on success, or the GzipError kind on failure.
    std::optional<dqvn::GzipErrorKind>
    gzip_failure(std::string_view input,
                 const dqvn::GzipLimits& limits = dqvn::GzipLimits{},
                 std::size_t chunk_size = 0)
    {
        try {
            dqvn::GzipDecoder decoder(limits);
            std::string output;
            CollectSink sink(output);
            if (chunk_size == 0) {
                decoder.feed(input, sink);
            } else {
                for (std::size_t offset = 0; offset < input.size();
                     offset += chunk_size) {
                    const std::size_t count =
                        std::min(chunk_size, input.size() - offset);
                    decoder.feed(
                        std::string_view(input.data() + offset, count), sink);
                }
            }
            decoder.finish();
            return std::nullopt;
        } catch (const dqvn::GzipError& error) {
            return error.kind();
        }
    }

    void
    feed_gzip_in_chunks(dqvn::GzipDecoder& decoder, std::string_view input,
                        std::size_t chunk_size, const dqvn::GzipSink& sink)
    {
        for (std::size_t offset = 0; offset < input.size();
             offset += chunk_size) {
            const std::size_t count =
                std::min(chunk_size, input.size() - offset);
            decoder.feed(std::string_view(input.data() + offset, count), sink);
        }
    }

    struct RecordedEvent
    {
        enum class Type
        {
            start,
            end,
            text,
        };

        Type type = Type::text;
        std::string name;
        std::vector<std::pair<std::string, std::string>> attributes;
        std::string text;
    };

    class RecordingXmlHandler : public dqvn::XmlHandler
    {
    public:
        void on_start_element(
            std::string_view name,
            const std::vector<dqvn::XmlAttribute>& attributes) override
        {
            RecordedEvent event;
            event.type = RecordedEvent::Type::start;
            event.name.assign(name.data(), name.size());
            for (const dqvn::XmlAttribute& attribute : attributes) {
                event.attributes.emplace_back(
                    std::string(attribute.name), std::string(attribute.value));
            }
            events_.push_back(std::move(event));
        }

        void on_end_element(std::string_view name) override
        {
            RecordedEvent event;
            event.type = RecordedEvent::Type::end;
            event.name.assign(name.data(), name.size());
            events_.push_back(std::move(event));
        }

        void on_text(std::string_view text) override
        {
            if (!events_.empty()
                && events_.back().type == RecordedEvent::Type::text) {
                events_.back().text.append(text.data(), text.size());
                return;
            }
            RecordedEvent event;
            event.type = RecordedEvent::Type::text;
            event.text.assign(text.data(), text.size());
            events_.push_back(std::move(event));
        }

        const std::vector<RecordedEvent>& events() const
        {
            return events_;
        }

    private:
        std::vector<RecordedEvent> events_;
    };

    std::string
    dump_events(const std::vector<RecordedEvent>& events)
    {
        std::string out;
        for (const RecordedEvent& event : events) {
            if (event.type == RecordedEvent::Type::start) {
                out += '+';
                out += event.name;
                for (const auto& attribute : event.attributes) {
                    out += ' ';
                    out += attribute.first;
                    out += '=';
                    out += attribute.second;
                }
                out += '\n';
            } else if (event.type == RecordedEvent::Type::end) {
                out += '-';
                out += event.name;
                out += '\n';
            } else {
                out += '=';
                out += event.text;
                out += '\n';
            }
        }
        return out;
    }

    void
    feed_in_chunks(dqvn::XmlParser& parser, std::string_view input,
                   std::size_t chunk_size)
    {
        if (chunk_size == 0) {
            parser.feed(input);
            return;
        }
        for (std::size_t offset = 0; offset < input.size();
             offset += chunk_size) {
            const std::size_t count =
                std::min(chunk_size, input.size() - offset);
            parser.feed(std::string_view(input.data() + offset, count));
        }
    }

    std::vector<RecordedEvent>
    xml_parse(std::string_view input,
              const dqvn::XmlLimits& limits = dqvn::XmlLimits{},
              std::size_t chunk_size = 0)
    {
        RecordingXmlHandler handler;
        dqvn::XmlParser parser(handler, limits);
        feed_in_chunks(parser, input, chunk_size);
        parser.finish();
        CPPUNIT_ASSERT(parser.finished());
        return handler.events();
    }

    // Returns std::nullopt on success, or the XmlError kind on failure.
    std::optional<dqvn::XmlErrorKind>
    xml_failure(std::string_view input,
                const dqvn::XmlLimits& limits = dqvn::XmlLimits{},
                std::size_t chunk_size = 0)
    {
        try {
            RecordingXmlHandler handler;
            dqvn::XmlParser parser(handler, limits);
            feed_in_chunks(parser, input, chunk_size);
            parser.finish();
            return std::nullopt;
        } catch (const dqvn::XmlError& error) {
            return error.kind();
        }
    }

    std::string
    nested_document(std::size_t depth)
    {
        std::string doc;
        for (std::size_t i = 0; i < depth; ++i)
            doc += "<n>";
        if (depth != 0)
            doc += "x";
        for (std::size_t i = 0; i < depth; ++i)
            doc += "</n>";
        return doc;
    }

    class ThrowingXmlHandler : public dqvn::XmlHandler
    {
    public:
        enum class Point
        {
            start,
            end,
            text,
        };

        explicit ThrowingXmlHandler(Point point) : point_(point) {}

        void on_start_element(
            std::string_view /*name*/,
            const std::vector<dqvn::XmlAttribute>& /*attributes*/) override
        {
            if (point_ == Point::start)
                throw std::runtime_error("xml start boom");
        }

        void on_end_element(std::string_view /*name*/) override
        {
            if (point_ == Point::end)
                throw std::runtime_error("xml end boom");
        }

        void on_text(std::string_view /*text*/) override
        {
            if (point_ == Point::text)
                throw std::runtime_error("xml text boom");
        }

    private:
        Point point_;
    };
}

class GzipSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(GzipSuite);
    CPPUNIT_TEST(testValidStreamingAndConcatenated);
    CPPUNIT_TEST(testEmptyAndBinaryPayloads);
    CPPUNIT_TEST(testTruncatedInput);
    CPPUNIT_TEST(testCorruptInputs);
    CPPUNIT_TEST(testOutputLimit);
    CPPUNIT_TEST(testExpansionLimit);
    CPPUNIT_TEST(testInputLimit);
    CPPUNIT_TEST(testLimitsAndUsageErrors);
    CPPUNIT_TEST(testSinkExceptions);
    CPPUNIT_TEST_SUITE_END();

public:
    void testValidStreamingAndConcatenated();
    void testEmptyAndBinaryPayloads();
    void testTruncatedInput();
    void testCorruptInputs();
    void testOutputLimit();
    void testExpansionLimit();
    void testInputLimit();
    void testLimitsAndUsageErrors();
    void testSinkExceptions();
};

CPPUNIT_TEST_SUITE_REGISTRATION(GzipSuite);

void
GzipSuite::testValidStreamingAndConcatenated()
{
    std::string payload;
    payload.resize(4096);
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] =
            static_cast<char>((i * 73 + i / 13) % 256);
    }
    const std::string compressed = gzip_compress(payload);
    CPPUNIT_ASSERT(compressed.size() < payload.size());

    CPPUNIT_ASSERT_EQUAL(payload, dqvn::gunzip_bounded(compressed));

    const std::size_t chunk_sizes[] = {1, 2, 7, 4096, 8192};
    for (std::size_t chunk_size : chunk_sizes) {
        dqvn::GzipDecoder decoder;
        std::string output;
        CollectSink sink(output);
        for (std::size_t offset = 0; offset < compressed.size();
             offset += chunk_size) {
            const std::size_t count =
                std::min(chunk_size, compressed.size() - offset);
            decoder.feed(
                std::string_view(compressed.data() + offset, count), sink);
        }
        CPPUNIT_ASSERT(!decoder.finished());
        decoder.finish();
        CPPUNIT_ASSERT(decoder.finished());
        CPPUNIT_ASSERT_EQUAL(payload, output);
        CPPUNIT_ASSERT_EQUAL(compressed.size(), decoder.input_bytes());
        CPPUNIT_ASSERT_EQUAL(payload.size(), decoder.output_bytes());
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(4 * 1024 * 1024),
                             decoder.limits().max_input_bytes);
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(16 * 1024 * 1024),
                             decoder.limits().max_output_bytes);
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(100),
                             decoder.limits().max_expansion_ratio);
    }

    const std::string joined =
        gzip_compress("first member") + gzip_compress("")
        + gzip_compress("second member");
    CPPUNIT_ASSERT_EQUAL(std::string("first membersecond member"),
                         dqvn::gunzip_bounded(joined));
    for (std::size_t chunk_size : {std::size_t{1}, std::size_t{3}}) {
        dqvn::GzipDecoder decoder;
        std::string output;
        CollectSink sink(output);
        feed_gzip_in_chunks(decoder, joined, chunk_size, sink);
        decoder.finish();
        CPPUNIT_ASSERT_EQUAL(std::string("first membersecond member"),
                             output);
    }
}

void
GzipSuite::testEmptyAndBinaryPayloads()
{
    const std::string empty_gzip = gzip_compress("");
    CPPUNIT_ASSERT_EQUAL(std::string(""),
                         dqvn::gunzip_bounded(empty_gzip));
    {
        dqvn::GzipDecoder decoder;
        std::string output;
        CollectSink sink(output);
        decoder.feed(empty_gzip, sink);
        decoder.finish();
        CPPUNIT_ASSERT(output.empty());
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0),
                             decoder.output_bytes());
    }

    const std::string binary =
        std::string("\x00\x01\x7f\x80\xff", 5) + std::string(300, '\0');
    const std::string compressed = gzip_compress(binary);
    CPPUNIT_ASSERT(binary == dqvn::gunzip_bounded(compressed));

    // Output limit zero accepts an empty gzip stream and rejects any byte.
    dqvn::GzipLimits zero_output;
    zero_output.max_output_bytes = 0;
    zero_output.max_expansion_ratio = 1000;
    CPPUNIT_ASSERT_EQUAL(std::string(""),
                         dqvn::gunzip_bounded(empty_gzip, zero_output));
    const std::optional<dqvn::GzipErrorKind> kind =
        gzip_failure(compressed, zero_output);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::output_limit, *kind);
}

void
GzipSuite::testTruncatedInput()
{
    const std::string compressed = gzip_compress(std::string(500, 'x'));
    CPPUNIT_ASSERT(compressed.size() > 10);
    const std::size_t cuts[] = {0, 1, 2, 10, compressed.size() / 2,
                                compressed.size() - 4,
                                compressed.size() - 1};
    for (std::size_t cut : cuts) {
        const std::string_view prefix(compressed.data(), cut);
        std::optional<dqvn::GzipErrorKind> kind = gzip_failure(prefix);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::truncated, *kind);

        kind = gzip_failure(prefix, dqvn::GzipLimits{}, 1);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::truncated, *kind);
    }

    // A truncated stream inside gunzip_bounded reports the same typed error.
    bool threw = false;
    try {
        dqvn::gunzip_bounded(
            std::string_view(compressed.data(), compressed.size() - 1));
    } catch (const dqvn::GzipError& error) {
        threw = true;
        CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::truncated, error.kind());
        CPPUNIT_ASSERT(std::string(error.what()).size() > 0);
    }
    CPPUNIT_ASSERT(threw);
}

void
GzipSuite::testCorruptInputs()
{
    const std::string payload = std::string(800, 'k');
    const std::string compressed = gzip_compress(payload);

    std::optional<dqvn::GzipErrorKind> kind =
        gzip_failure("not gzip data");
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::malformed, *kind);

    kind = gzip_failure(zlib_compress(payload));
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::malformed, *kind);

    std::string bad_magic = compressed;
    bad_magic[0] = 'X';
    kind = gzip_failure(bad_magic);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::malformed, *kind);

    std::string bad_payload = compressed;
    bad_payload[compressed.size() / 2] =
        static_cast<char>(bad_payload[compressed.size() / 2] ^ 0xFF);
    kind = gzip_failure(bad_payload);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::malformed, *kind);

    std::string bad_crc = compressed;
    bad_crc[bad_crc.size() - 8] =
        static_cast<char>(bad_crc[bad_crc.size() - 8] ^ 0xFF);
    kind = gzip_failure(bad_crc);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::malformed, *kind);

    std::string bad_isize = compressed;
    bad_isize[bad_isize.size() - 1] =
        static_cast<char>(bad_isize[bad_isize.size() - 1] ^ 0xFF);
    kind = gzip_failure(bad_isize);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::malformed, *kind);

    kind = gzip_failure(compressed + std::string("garbage"));
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::malformed, *kind);

    // Trailing garbage arriving in a later feed is also rejected.
    {
        dqvn::GzipDecoder decoder;
        std::string output;
        CollectSink sink(output);
        decoder.feed(compressed, sink);
        bool threw = false;
        try {
            decoder.feed("xxxx", sink);
        } catch (const dqvn::GzipError& error) {
            threw = true;
            CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::malformed,
                                 error.kind());
        }
        CPPUNIT_ASSERT(threw);
    }
}

void
GzipSuite::testOutputLimit()
{
    const std::string payload(10000, 'A');
    const std::string compressed = gzip_compress(payload);

    dqvn::GzipLimits limits;
    limits.max_output_bytes = payload.size();
    limits.max_expansion_ratio = 100000;
    CPPUNIT_ASSERT_EQUAL(payload, dqvn::gunzip_bounded(compressed, limits));

    limits.max_output_bytes = payload.size() - 1;
    std::optional<dqvn::GzipErrorKind> kind =
        gzip_failure(compressed, limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::output_limit, *kind);

    kind = gzip_failure(compressed, limits, 1);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::output_limit, *kind);
}

void
GzipSuite::testExpansionLimit()
{
    const std::string payload(1024 * 1024, '\0');
    const std::string compressed = gzip_compress(payload);
    CPPUNIT_ASSERT(compressed.size() < 4096);

    // Default ratio 100 rejects the decompression-bomb expansion well under
    // the output byte cap.
    std::optional<dqvn::GzipErrorKind> kind = gzip_failure(compressed);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::expansion_limit, *kind);

    dqvn::GzipLimits tight_ratio;
    tight_ratio.max_output_bytes = 4 * 1024 * 1024;
    tight_ratio.max_expansion_ratio = 10;
    kind = gzip_failure(compressed, tight_ratio);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::expansion_limit, *kind);

    dqvn::GzipLimits allowed;
    allowed.max_output_bytes = 4 * 1024 * 1024;
    allowed.max_expansion_ratio = 100000;
    CPPUNIT_ASSERT(payload == dqvn::gunzip_bounded(compressed, allowed));
}

void
GzipSuite::testInputLimit()
{
    const std::string payload = std::string(200, 'z');
    const std::string compressed = gzip_compress(payload);

    dqvn::GzipLimits exact;
    exact.max_input_bytes = compressed.size();
    CPPUNIT_ASSERT_EQUAL(payload, dqvn::gunzip_bounded(compressed, exact));

    dqvn::GzipLimits shorter = exact;
    shorter.max_input_bytes = compressed.size() - 1;
    std::optional<dqvn::GzipErrorKind> kind =
        gzip_failure(compressed, shorter);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::input_limit, *kind);

    kind = gzip_failure(compressed, shorter, 1);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::input_limit, *kind);

    // An input limit smaller than the very first chunk fails before zlib sees
    // the over-limit bytes.
    dqvn::GzipLimits tiny;
    tiny.max_input_bytes = 4;
    kind = gzip_failure(compressed, tiny);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::GzipErrorKind::input_limit, *kind);
}

void
GzipSuite::testLimitsAndUsageErrors()
{
    dqvn::GzipLimits bad_input;
    bad_input.max_input_bytes = 0;
    bool threw = false;
    try {
        dqvn::GzipDecoder decoder(bad_input);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    dqvn::GzipLimits bad_ratio;
    bad_ratio.max_expansion_ratio = 0;
    threw = false;
    try {
        dqvn::GzipDecoder decoder(bad_ratio);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    const std::string compressed = gzip_compress("hello");
    dqvn::GzipDecoder decoder;
    std::string output;
    CollectSink sink(output);
    decoder.feed(compressed, sink);
    decoder.finish();
    CPPUNIT_ASSERT(decoder.finished());

    threw = false;
    try {
        decoder.feed(compressed, sink);
    } catch (const std::logic_error&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    threw = false;
    try {
        decoder.finish();
    } catch (const std::logic_error&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    dqvn::GzipDecoder empty_sink_decoder;
    threw = false;
    try {
        empty_sink_decoder.feed(compressed, dqvn::GzipSink{});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);
}

void
GzipSuite::testSinkExceptions()
{
    const std::string compressed = gzip_compress("hello world");
    dqvn::GzipDecoder decoder;
    bool threw = false;
    try {
        decoder.feed(compressed, ThrowingGzipSink{});
    } catch (const std::runtime_error& error) {
        threw = true;
        CPPUNIT_ASSERT_EQUAL(std::string("gzip sink boom"),
                             std::string(error.what()));
    }
    CPPUNIT_ASSERT(threw);

    // A decoder that failed through the sink cannot be reused.
    bool logic_threw = false;
    std::string output;
    try {
        decoder.feed(compressed, CollectSink(output));
    } catch (const std::logic_error&) {
        logic_threw = true;
    }
    CPPUNIT_ASSERT(logic_threw);
}

class XmlParserSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(XmlParserSuite);
    CPPUNIT_TEST(testValidDocumentEvents);
    CPPUNIT_TEST(testChunkedFeedingMatchesWhole);
    CPPUNIT_TEST(testLotwShapedDocuments);
    CPPUNIT_TEST(testMalformedInput);
    CPPUNIT_TEST(testTruncatedInput);
    CPPUNIT_TEST(testDoctypeAndEntityRejection);
    CPPUNIT_TEST(testUtf8Validation);
    CPPUNIT_TEST(testXmlCharacterValidation);
    CPPUNIT_TEST(testDeclarationEncodingAndVersion);
    CPPUNIT_TEST(testDepthAndCountLimits);
    CPPUNIT_TEST(testNameAndAttributeLimits);
    CPPUNIT_TEST(testTextSizeLimit);
    CPPUNIT_TEST(testInputSizeLimit);
    CPPUNIT_TEST(testCallbackExceptions);
    CPPUNIT_TEST(testUsageErrors);
    CPPUNIT_TEST_SUITE_END();

public:
    void testValidDocumentEvents();
    void testChunkedFeedingMatchesWhole();
    void testLotwShapedDocuments();
    void testMalformedInput();
    void testTruncatedInput();
    void testDoctypeAndEntityRejection();
    void testUtf8Validation();
    void testXmlCharacterValidation();
    void testDeclarationEncodingAndVersion();
    void testDepthAndCountLimits();
    void testNameAndAttributeLimits();
    void testTextSizeLimit();
    void testInputSizeLimit();
    void testCallbackExceptions();
    void testUsageErrors();
};

CPPUNIT_TEST_SUITE_REGISTRATION(XmlParserSuite);

void
XmlParserSuite::testValidDocumentEvents()
{
    const std::string doc =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<!-- comment with <!DOCTYPE ignored> and &amp; text -->\n"
        "<?processing instruction ignored?>\n"
        "<r a=\"1\" b=\"two\">hello &amp; world"
        "<c x='single'>x</c>"
        "tail<d/><e>caf\xC3\xA9 \xF0\x9F\x98\x80 &#65; &#x42; "
        "&lt;&gt;&quot;&apos;</e>"
        "<![CDATA[<raw> & text]]></r>";
    const std::string expected =
        "+r a=1 b=two\n"
        "=hello & world\n"
        "+c x=single\n"
        "=x\n"
        "-c\n"
        "=tail\n"
        "+d\n"
        "-d\n"
        "+e\n"
        "=caf\xC3\xA9 \xF0\x9F\x98\x80 A B <>\"'\n"
        "-e\n"
        "=<raw> & text\n"
        "-r\n";
    CPPUNIT_ASSERT_EQUAL(expected, dump_events(xml_parse(doc)));

    const std::string minimal = "<root/>";
    CPPUNIT_ASSERT_EQUAL(std::string("+root\n-root\n"),
                         dump_events(xml_parse(minimal)));
    CPPUNIT_ASSERT_EQUAL(std::string("+root\n-root\n"),
                         dump_events(xml_parse(minimal, dqvn::XmlLimits{},
                                               std::size_t{1})));
}

void
XmlParserSuite::testChunkedFeedingMatchesWhole()
{
    const std::string doc =
        "\xEF\xBB\xBF<?xml version='1.0' encoding='UTF-8'?>\n"
        "<r attr=\"caf\xC3\xA9\">A\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80"
        "&amp;&#x1F600;<b>split text</b><c a=\"1\" b=\"2\"/></r>";
    const std::string expected =
        "+r attr=caf\xC3\xA9\n"
        "=A\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80&\xF0\x9F\x98\x80\n"
        "+b\n"
        "=split text\n"
        "-b\n"
        "+c a=1 b=2\n"
        "-c\n"
        "-r\n";
    CPPUNIT_ASSERT_EQUAL(expected, dump_events(xml_parse(doc)));
    const std::size_t chunk_sizes[] = {1, 2, 3, 5, 13, 64};
    for (std::size_t chunk_size : chunk_sizes) {
        CPPUNIT_ASSERT_EQUAL(expected,
                             dump_events(xml_parse(doc, dqvn::XmlLimits{},
                                                   chunk_size)));
    }
}

void
XmlParserSuite::testLotwShapedDocuments()
{
    const std::string crl =
        "<LoTW_CRL><Serial>777660</Serial>"
        "<Status>Superceded</Status></LoTW_CRL>";
    const std::string expected_crl =
        "+LoTW_CRL\n"
        "+Serial\n"
        "=777660\n"
        "-Serial\n"
        "+Status\n"
        "=Superceded\n"
        "-Status\n"
        "-LoTW_CRL\n";
    CPPUNIT_ASSERT_EQUAL(expected_crl, dump_events(xml_parse(crl)));
    CPPUNIT_ASSERT_EQUAL(expected_crl,
                         dump_events(xml_parse(crl, dqvn::XmlLimits{},
                                               std::size_t{1})));

    const std::string pem_text = "-----BEGIN CERTIFICATE-----\nQUJD\n"
                                 "-----END CERTIFICATE-----\n";
    const std::string tbk =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<TQSL_Configuration>\n"
        "<!-- Warning! If you directly edit this file, you are responsible. -->\n"
        "<Certificates>\n"
        "<RootCert>" + pem_text + "</RootCert>\n"
        "<UserCert CallSign=\"K2CR/3\" dxcc=\"291\" serial=\"777660\">\n"
        "<SignedCert>" + pem_text + "</SignedCert>\n"
        "<PrivateKey>QUJDREVGRw==</PrivateKey>\n"
        "</UserCert>\n"
        "</Certificates>\n"
        "</TQSL_Configuration>\n";
    const std::vector<RecordedEvent> events =
        xml_parse(tbk, dqvn::XmlLimits{}, std::size_t{7});
    const std::string dumped = dump_events(events);
    CPPUNIT_ASSERT(dumped.find("+UserCert CallSign=K2CR/3 dxcc=291 "
                               "serial=777660\n")
                   != std::string::npos);
    CPPUNIT_ASSERT(dumped.find("=" + pem_text + "\n") != std::string::npos);
    CPPUNIT_ASSERT(dumped.find("=QUJDREVGRw==\n") != std::string::npos);

    // A realistically sized text node (several kB of base64) parses under the
    // default per-text bound.
    const std::string large_text(8192, 'A');
    const std::string big_doc = "<a>" + large_text + "</a>";
    const std::vector<RecordedEvent> big_events = xml_parse(big_doc);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), big_events.size());
    CPPUNIT_ASSERT_EQUAL(large_text, big_events[1].text);
}

void
XmlParserSuite::testMalformedInput()
{
    const std::string malformed[] = {
        "<a></b>",
        "<a><b></a></b>",
        "<a x=\"1\" x=\"2\"/>",
        "<a x=1/>",
        "<a b=\"1\"c=\"2\"/>",
        "<a/>junk",
        "<a/><b/>",
        "plain text",
        "<1a/>",
        "<a b=\"&\"/>",
        "<a><b></a>",
    };
    for (const std::string& doc : malformed) {
        const std::optional<dqvn::XmlErrorKind> kind = xml_failure(doc);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::malformed, *kind);
    }
    // One malformed case with events before the failure still throws and
    // preserves the typed error.
    RecordingXmlHandler handler;
    dqvn::XmlParser parser(handler);
    bool threw = false;
    try {
        parser.feed("<a><b></a></b>");
        parser.finish();
    } catch (const dqvn::XmlError& error) {
        threw = true;
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::malformed, error.kind());
        CPPUNIT_ASSERT(std::string(error.what()).size() > 0);
    }
    CPPUNIT_ASSERT(threw);
    CPPUNIT_ASSERT(!handler.events().empty());

    // Invalid character references are a character error, not a crash.
    const std::string bad_refs[] = {
        "<a>&#xD800;</a>",
        "<a>&#0;</a>",
        "<a b=\"&#xFFFE;\"/>",
    };
    for (const std::string& doc : bad_refs) {
        const std::optional<dqvn::XmlErrorKind> kind = xml_failure(doc);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::invalid_character, *kind);
    }
}

void
XmlParserSuite::testTruncatedInput()
{
    const std::string truncated[] = {
        "",
        "   \n",
        "<a>",
        "<a><b>text</b>",
        "<a b=\"1\"",
        "<a b=\"1\" x",
        "<?xml version=\"1.0\"",
        "<a>text",
    };
    for (const std::string& doc : truncated) {
        std::optional<dqvn::XmlErrorKind> kind = xml_failure(doc);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::truncated, *kind);

        kind = xml_failure(doc, dqvn::XmlLimits{}, 1);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::truncated, *kind);
    }

    // An incomplete UTF-8 sequence at end of input is truncated input.
    const std::string partial_utf8 = "<a>" + bytes({0xC3});
    std::optional<dqvn::XmlErrorKind> kind = xml_failure(partial_utf8);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::truncated, *kind);

    kind = xml_failure(partial_utf8, dqvn::XmlLimits{}, 1);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::truncated, *kind);
}

void
XmlParserSuite::testDoctypeAndEntityRejection()
{
    const std::string forbidden_docs[] = {
        "<!DOCTYPE a><a/>",
        "<!DOCTYPE a SYSTEM \"file:///etc/passwd\"><a/>",
        "<!DOCTYPE a [<!ENTITY x \"hello\">]><a>&x;</a>",
        "<!DOCTYPE a [<!ENTITY x \"aaa\"><!ENTITY y \"&x;&x;&x;\">]>"
        "<a>&y;</a>",
        "<!DOCTYPE a [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><a>&e;</a>",
    };
    for (const std::string& doc : forbidden_docs) {
        RecordingXmlHandler handler;
        dqvn::XmlParser parser(handler);
        bool threw = false;
        try {
            parser.feed(doc);
            parser.finish();
        } catch (const dqvn::XmlError& error) {
            threw = true;
            CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::doctype_forbidden,
                                 error.kind());
            CPPUNIT_ASSERT(std::string(error.what()).size() > 0);
        }
        CPPUNIT_ASSERT(threw);
        CPPUNIT_ASSERT(handler.events().empty());
    }

    // Undefined entity references without a DTD are rejected too.
    const std::optional<dqvn::XmlErrorKind> kind =
        xml_failure("<a>&undefined;</a>");
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::entity_forbidden, *kind);

    // DOCTYPE-like text inside a comment or CDATA is not markup and is safe.
    const std::string harmless =
        "<a><!-- <!DOCTYPE x> -->ok<![CDATA[<!ENTITY y>]]></a>";
    const std::string expected =
        "+a\n"
        "=ok<!ENTITY y>\n"
        "-a\n";
    CPPUNIT_ASSERT_EQUAL(expected, dump_events(xml_parse(harmless)));
}

void
XmlParserSuite::testUtf8Validation()
{
    const std::string invalid_sequences[] = {
        bytes({0x80}),
        bytes({0xBF}),
        bytes({0xC0, 0x80}),
        bytes({0xC1, 0xBF}),
        bytes({0xC3}),
        bytes({0xE0, 0x80, 0x80}),
        bytes({0xE0, 0x9F, 0xBF}),
        bytes({0xED, 0xA0, 0x80}),
        bytes({0xED, 0xBF, 0xBF}),
        bytes({0xE2, 0x82}),
        bytes({0xF0, 0x80, 0x80, 0x80}),
        bytes({0xF0, 0x8F, 0xBF, 0xBF}),
        bytes({0xF4, 0x90, 0x80, 0x80}),
        bytes({0xF5, 0x80, 0x80, 0x80}),
        bytes({0xFF}),
        bytes({0xFE}),
        bytes({0xFF, 0xFE, 0x3C, 0x00}),
    };
    for (const std::string& sequence : invalid_sequences) {
        const std::string doc = "<a>" + sequence + "</a>";
        std::optional<dqvn::XmlErrorKind> kind = xml_failure(doc);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::invalid_utf8, *kind);

        kind = xml_failure(doc, dqvn::XmlLimits{}, 1);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::invalid_utf8, *kind);
    }

    // Invalid continuation arriving in a later feed is rejected, not passed
    // to expat.
    const std::string split_bad = "<a>" + bytes({0xC3}) + "(</a>";
    const std::optional<dqvn::XmlErrorKind> kind =
        xml_failure(split_bad, dqvn::XmlLimits{}, 1);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::invalid_utf8, *kind);

    // Valid multi-byte sequences split across chunks succeed.
    const std::string valid =
        "<a>" + bytes({0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x98, 0x80})
        + "</a>";
    const std::string expected =
        "+a\n"
        "=" + bytes({0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x98, 0x80})
        + "\n"
        "-a\n";
    for (std::size_t chunk_size = 1; chunk_size <= 4; ++chunk_size) {
        CPPUNIT_ASSERT_EQUAL(expected,
                             dump_events(xml_parse(valid, dqvn::XmlLimits{},
                                                   chunk_size)));
    }
}

void
XmlParserSuite::testXmlCharacterValidation()
{
    const unsigned int illegal_controls[] = {0x00, 0x01, 0x08, 0x0B,
                                             0x0C, 0x0E, 0x1F};
    for (unsigned int value : illegal_controls) {
        const std::string doc = "<a>" + bytes({value}) + "</a>";
        std::optional<dqvn::XmlErrorKind> kind = xml_failure(doc);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::invalid_character, *kind);
    }

    const std::string forbidden_code_points[] = {
        bytes({0xEF, 0xBF, 0xBE}),  // U+FFFE
        bytes({0xEF, 0xBF, 0xBF}),  // U+FFFF
    };
    for (const std::string& sequence : forbidden_code_points) {
        const std::string doc = "<a>" + sequence + "</a>";
        const std::optional<dqvn::XmlErrorKind> kind = xml_failure(doc);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::invalid_character, *kind);
    }

    // Tab, LF, CR and DEL are valid XML 1.0 characters; CR is normalized to
    // LF by XML end-of-line handling.
    const std::string valid_controls = "<a>\t\n\r\x7F</a>";
    const std::string expected =
        "+a\n"
        "=\t\n\n\x7F\n"
        "-a\n";
    CPPUNIT_ASSERT_EQUAL(expected, dump_events(xml_parse(valid_controls)));

    // Illegal characters in attribute values are rejected as well.
    const std::string attr_bad = "<a x=\"" + bytes({0x01}) + "\"/>";
    const std::optional<dqvn::XmlErrorKind> kind = xml_failure(attr_bad);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::invalid_character, *kind);
}

void
XmlParserSuite::testDeclarationEncodingAndVersion()
{
    const std::string valid_docs[] = {
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><a/>",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><a/>",
        "<?xml version=\"1.0\" encoding='Utf-8'?><a/>",
        "<?xml version=\"1.0\"?><a/>",
        "<a/>",
    };
    for (const std::string& doc : valid_docs) {
        CPPUNIT_ASSERT(dump_events(xml_parse(doc)).find("+a\n") != std::string::npos);
    }

    const std::string encodings[] = {"ISO-8859-1", "UTF-16", "US-ASCII",
                                     "utf8", "windows-1252"};
    for (const std::string& encoding : encodings) {
        const std::string doc =
            "<?xml version=\"1.0\" encoding=\"" + encoding + "\"?><a/>";
        std::optional<dqvn::XmlErrorKind> kind = xml_failure(doc);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::unsupported_encoding, *kind);

        kind = xml_failure(doc, dqvn::XmlLimits{}, 1);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::unsupported_encoding, *kind);
    }

    const std::string unsupported_version_doc =
        "<?xml version=\"1.1\"?><a/>";
    std::optional<dqvn::XmlErrorKind> kind =
        xml_failure(unsupported_version_doc);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::unsupported_version, *kind);
    kind = xml_failure(unsupported_version_doc, dqvn::XmlLimits{}, 1);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::unsupported_version, *kind);

    // Malformed version values are rejected by expat as malformed XML.
    const std::string bad_versions[] = {"1.0.0", "2.0", "abc", ""};
    for (const std::string& version : bad_versions) {
        const std::string doc =
            "<?xml version=\"" + version + "\"?><a/>";
        kind = xml_failure(doc);
        CPPUNIT_ASSERT(kind.has_value());
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::malformed, *kind);
    }
}

void
XmlParserSuite::testDepthAndCountLimits()
{
    // Default depth bound is 64: depth 64 succeeds, 65 is rejected.
    const std::string depth64 = nested_document(64);
    const std::vector<RecordedEvent> events = xml_parse(depth64);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(129), events.size());

    const std::optional<dqvn::XmlErrorKind> kind =
        xml_failure(nested_document(65));
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::depth_exceeded, *kind);

    dqvn::XmlLimits depth_limits;
    depth_limits.max_depth = 3;
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(7),
                         xml_parse(nested_document(3), depth_limits).size());
    std::optional<dqvn::XmlErrorKind> depth_kind =
        xml_failure(nested_document(4), depth_limits);
    CPPUNIT_ASSERT(depth_kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::depth_exceeded, *depth_kind);

    depth_limits.max_depth = 2;
    CPPUNIT_ASSERT(!xml_failure("<r><a/><b/></r>", depth_limits).has_value());

    dqvn::XmlLimits element_limits;
    element_limits.max_elements = 2;
    CPPUNIT_ASSERT(!xml_failure("<r><a/></r>", element_limits).has_value());
    std::optional<dqvn::XmlErrorKind> element_kind =
        xml_failure("<r><a/><b/></r>", element_limits);
    CPPUNIT_ASSERT(element_kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::element_count_exceeded,
                         *element_kind);
    element_limits.max_elements = 0;
    element_kind = xml_failure("<r/>", element_limits);
    CPPUNIT_ASSERT(element_kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::element_count_exceeded,
                         *element_kind);

    dqvn::XmlLimits attribute_limits;
    attribute_limits.max_attributes = 2;
    CPPUNIT_ASSERT(!xml_failure("<r a=\"1\"><c b=\"2\"/></r>",
                                attribute_limits).has_value());
    std::optional<dqvn::XmlErrorKind> attribute_kind =
        xml_failure("<r a=\"1\" b=\"2\" c=\"3\"/>", attribute_limits);
    CPPUNIT_ASSERT(attribute_kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::attribute_count_exceeded,
                         *attribute_kind);

    dqvn::XmlLimits per_element;
    per_element.max_attributes_per_element = 1;
    attribute_kind = xml_failure("<r a=\"1\" b=\"2\"/>", per_element);
    CPPUNIT_ASSERT(attribute_kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::attribute_count_exceeded,
                         *attribute_kind);
    CPPUNIT_ASSERT(!xml_failure("<r a=\"1\"><c b=\"2\"/></r>",
                                per_element).has_value());
    per_element.max_attributes_per_element = 0;
    CPPUNIT_ASSERT(!xml_failure("<r/>", per_element).has_value());
    attribute_kind = xml_failure("<r a=\"1\"/>", per_element);
    CPPUNIT_ASSERT(attribute_kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::attribute_count_exceeded,
                         *attribute_kind);
}

void
XmlParserSuite::testNameAndAttributeLimits()
{
    dqvn::XmlLimits name_limits;
    name_limits.max_name_bytes = 3;
    CPPUNIT_ASSERT(!xml_failure("<abc/>", name_limits).has_value());
    std::optional<dqvn::XmlErrorKind> kind =
        xml_failure("<abcd/>", name_limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::name_size_exceeded, *kind);

    CPPUNIT_ASSERT(!xml_failure("<a bcd=\"1\"/>", name_limits).has_value());
    kind = xml_failure("<a bcde=\"1\"/>", name_limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::name_size_exceeded, *kind);

    dqvn::XmlLimits value_limits;
    value_limits.max_attribute_value_bytes = 4;
    CPPUNIT_ASSERT(!xml_failure("<a x=\"1234\"/>", value_limits).has_value());
    kind = xml_failure("<a x=\"12345\"/>", value_limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::attribute_size_exceeded, *kind);
    // The bound applies to the expanded value: five entity-expanded bytes
    // exceed the limit even though the literal is ten bytes.
    kind = xml_failure("<a x=\"&amp;&amp;&amp;&amp;&amp;\"/>", value_limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::attribute_size_exceeded, *kind);
    CPPUNIT_ASSERT(!xml_failure("<a x=\"&#65;&#66;&#67;&#68;\"/>",
                                value_limits).has_value());

    dqvn::XmlLimits total_limits;
    total_limits.max_attribute_bytes = 6;
    CPPUNIT_ASSERT(!xml_failure("<a x=\"1\" y=\"2\" z=\"3\"/>",
                                total_limits).has_value());
    kind = xml_failure("<a x=\"1\" y=\"2\" z=\"33\"/>", total_limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::attribute_size_exceeded, *kind);
    total_limits.max_attribute_bytes = 0;
    CPPUNIT_ASSERT(!xml_failure("<a/>", total_limits).has_value());
    kind = xml_failure("<a x=\"\"/>", total_limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::attribute_size_exceeded, *kind);
}

void
XmlParserSuite::testTextSizeLimit()
{
    dqvn::XmlLimits limits;
    limits.max_text_bytes = 4;
    CPPUNIT_ASSERT(!xml_failure("<a>1234</a>", limits).has_value());
    std::optional<dqvn::XmlErrorKind> kind =
        xml_failure("<a>12345</a>", limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::text_size_exceeded, *kind);

    // Chunk boundaries do not reset the text run limit.
    kind = xml_failure("<a>12345</a>", limits, 1);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::text_size_exceeded, *kind);

    // Entity and character-reference expansion count toward the limit.
    kind = xml_failure("<a>&amp;&amp;&amp;&amp;&amp;</a>", limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::text_size_exceeded, *kind);
    kind = xml_failure("<a>&#65;&#66;&#67;&#68;&#69;</a>", limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::text_size_exceeded, *kind);

    // CDATA content counts as character data.
    kind = xml_failure("<a><![CDATA[12345]]></a>", limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::text_size_exceeded, *kind);
    CPPUNIT_ASSERT(!xml_failure("<a><![CDATA[1234]]></a>", limits).has_value());

    // Element boundaries reset the run so each sibling text is bounded
    // independently.
    dqvn::XmlLimits run_limits;
    run_limits.max_text_bytes = 3;
    CPPUNIT_ASSERT(!xml_failure("<r>abc<c>def</c>ghi</r>",
                                run_limits).has_value());
    kind = xml_failure("<r>abcd<c>def</c></r>", run_limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::text_size_exceeded, *kind);

    // Zero allows no text at all, including whitespace-only content.
    dqvn::XmlLimits no_text;
    no_text.max_text_bytes = 0;
    CPPUNIT_ASSERT(!xml_failure("<a/>", no_text).has_value());
    kind = xml_failure("<a>x</a>", no_text);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::text_size_exceeded, *kind);
    kind = xml_failure("<a> </a>", no_text);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::text_size_exceeded, *kind);
}

void
XmlParserSuite::testInputSizeLimit()
{
    const std::string doc = "<a>123</a>";
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(10), doc.size());
    dqvn::XmlLimits limits;
    limits.max_input_bytes = doc.size();
    CPPUNIT_ASSERT(!xml_failure(doc, limits).has_value());

    limits.max_input_bytes = doc.size() - 1;
    std::optional<dqvn::XmlErrorKind> kind = xml_failure(doc, limits);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::input_size_exceeded, *kind);
    kind = xml_failure(doc, limits, 1);
    CPPUNIT_ASSERT(kind.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::input_size_exceeded, *kind);

    // The limit is checked before any bytes of the over-limit chunk are
    // parsed, and the parser reports the accepted byte count.
    RecordingXmlHandler handler;
    dqvn::XmlParser parser(handler, limits);
    parser.feed("<a>");
    parser.feed("123");
    bool threw = false;
    try {
        parser.feed("</a>");
    } catch (const dqvn::XmlError& error) {
        threw = true;
        CPPUNIT_ASSERT_EQUAL(dqvn::XmlErrorKind::input_size_exceeded,
                             error.kind());
    }
    CPPUNIT_ASSERT(threw);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(6), parser.input_bytes());
    // Only the accepted first two chunks were parsed before the over-limit
    // chunk arrived: the start tag and its text.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), handler.events().size());

    dqvn::XmlLimits valid_limits;
    valid_limits.max_input_bytes = doc.size();
    RecordingXmlHandler ok_handler;
    dqvn::XmlParser ok_parser(ok_handler, valid_limits);
    ok_parser.feed("");
    ok_parser.feed(doc.substr(0, 4));
    ok_parser.feed(doc.substr(4));
    CPPUNIT_ASSERT(!ok_parser.finished());
    ok_parser.finish();
    CPPUNIT_ASSERT(ok_parser.finished());
    CPPUNIT_ASSERT_EQUAL(doc.size(), ok_parser.input_bytes());
    CPPUNIT_ASSERT_EQUAL(valid_limits.max_input_bytes,
                         ok_parser.limits().max_input_bytes);
}

void
XmlParserSuite::testCallbackExceptions()
{
    const ThrowingXmlHandler::Point points[] = {
        ThrowingXmlHandler::Point::start,
        ThrowingXmlHandler::Point::end,
        ThrowingXmlHandler::Point::text,
    };
    const std::string expected_messages[] = {
        "xml start boom",
        "xml end boom",
        "xml text boom",
    };
    for (std::size_t i = 0; i < 3; ++i) {
        ThrowingXmlHandler handler(points[i]);
        dqvn::XmlParser parser(handler);
        bool threw = false;
        try {
            parser.feed("<a>x</a>");
            parser.finish();
        } catch (const std::runtime_error& error) {
            threw = true;
            CPPUNIT_ASSERT_EQUAL(expected_messages[i],
                                 std::string(error.what()));
        }
        CPPUNIT_ASSERT(threw);

        bool logic_threw = false;
        try {
            parser.feed("<a/>");
        } catch (const std::logic_error&) {
            logic_threw = true;
        }
        CPPUNIT_ASSERT(logic_threw);
    }
}

void
XmlParserSuite::testUsageErrors()
{
    dqvn::XmlLimits zero_input;
    zero_input.max_input_bytes = 0;
    bool threw = false;
    try {
        RecordingXmlHandler handler;
        dqvn::XmlParser parser(handler, zero_input);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    dqvn::XmlLimits zero_depth;
    zero_depth.max_depth = 0;
    threw = false;
    try {
        RecordingXmlHandler handler;
        dqvn::XmlParser parser(handler, zero_depth);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    RecordingXmlHandler handler;
    dqvn::XmlParser parser(handler);
    parser.feed("<a/>");
    parser.finish();
    CPPUNIT_ASSERT(parser.finished());

    threw = false;
    try {
        parser.finish();
    } catch (const std::logic_error&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    threw = false;
    try {
        parser.feed("<a/>");
    } catch (const std::logic_error&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    RecordingXmlHandler failed_handler;
    dqvn::XmlParser failed_parser(failed_handler);
    threw = false;
    try {
        failed_parser.feed("<a></b>");
    } catch (const dqvn::XmlError&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    threw = false;
    try {
        failed_parser.feed("<a/>");
    } catch (const std::logic_error&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    threw = false;
    try {
        failed_parser.finish();
    } catch (const std::logic_error&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);
}
