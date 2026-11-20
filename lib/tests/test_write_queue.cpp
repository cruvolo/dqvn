// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::WriteQueue (lib/src/WriteQueue.cpp), folded into
// libdqvn.so and run via `make test`.
//
// Boost.Asio permits only one write on a socket at a time, so a connection
// that sends from several places -- a relay, a keepalive ping, an error, a
// goodbye -- has to order its frames.  The queue accepts a frame at any moment
// and in any state: it writes the frames in order, one at a time, keeps each
// frame alive until its write completes, and drops a frame whose socket has
// gone rather than dereferencing anything dead.
//
// These tests drive the queue against a real loopback socket pair.  Note that
// every frame handed to it here is a temporary string: the queue must own the
// bytes until the write completes, which is exactly what the previous
// per-call buffer did not do.

#include <chrono>
#include <thread>
#include <cstddef>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <Log.h>
#include <WriteQueue.h>

#include "test_support.h"

#include <boost/core/null_deleter.hpp>
#include <boost/log/core/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/system/error_code.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace
{
    using tcp = boost::asio::ip::tcp;

    // A connected loopback socket pair: `client` is handed to the queue and
    // `server` receives what it writes.  Both ends are created synchronously,
    // so the test needs no second thread.
    struct SocketPair
    {
        SocketPair()
            : acceptor(io)
            , client(io)
            , server(io)
        {
            const boost::asio::ip::address loopback =
                boost::asio::ip::make_address("127.0.0.1");
            acceptor.open(tcp::v4());
            acceptor.bind(tcp::endpoint(loopback, 0));
            acceptor.listen(1);
            client.connect(
                tcp::endpoint(loopback, acceptor.local_endpoint().port()));
            acceptor.accept(server);
        }

        // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
        boost::asio::io_context& io = dqvn_test::io_context_for_test();
        tcp::acceptor acceptor;
        tcp::socket client;
        tcp::socket server;
    };

    // Reads '\n'-terminated lines from a socket.  The buffer is kept between
    // calls: one read can deliver several frames, and the ones after the first
    // must not be dropped.  A read that never arrives fails the test instead of
    // hanging it.  The socket is put in non-blocking mode, and the wait for data
    // is a deadline-bounded loop over read_some() with a short sleep in between,
    // so no platform poll()/recv() is needed.
    struct LineReader
    {
        explicit LineReader(tcp::socket& s) : socket(s)
        {
            boost::system::error_code ec;
            socket.non_blocking(true, ec);
            if (ec)
                throw std::runtime_error("LineReader: non_blocking: " + ec.message());
        }

        std::string next(int timeout_ms = 3000)
        {
            const std::chrono::steady_clock::time_point deadline =
                std::chrono::steady_clock::now() +
                std::chrono::milliseconds(timeout_ms);
            for (;;) {
                const std::string::size_type nl = buf.find('\n');
                if (nl != std::string::npos) {
                    std::string line = buf.substr(0, nl);
                    buf.erase(0, nl + 1);
                    return line;
                }
                if (std::chrono::steady_clock::now() >= deadline)
                    throw std::runtime_error("LineReader: timed out");

                boost::system::error_code ec;
                const std::size_t n = socket.read_some(boost::asio::buffer(chunk), ec);
                if (ec == boost::asio::error::would_block ||
                    ec == boost::asio::error::try_again) {
                    // Nothing yet; sleep for one short slice and try again.
                    wait_slice(deadline);
                    continue;
                }
                if (ec)
                    throw std::runtime_error("LineReader: socket closed: " + ec.message());
                if (n == 0)
                    throw std::runtime_error("LineReader: socket closed");
                buf.append(chunk, n);
            }
        }

        tcp::socket& socket;
        std::string buf;

    private:
        // Sleep for one short slice, but never past the deadline.
        void wait_slice(const std::chrono::steady_clock::time_point deadline)
        {
            const std::chrono::steady_clock::time_point now =
                std::chrono::steady_clock::now();
            const std::chrono::steady_clock::time_point wake =
                (deadline - now < std::chrono::milliseconds(1))
                    ? deadline
                    : now + std::chrono::milliseconds(1);
            // A plain sleep, not a timer: the test does not run this socket's
            // io_context here, so a second io_context plus a steady_timer per
            // poll slice would be needless churn.  Worse, on Windows a context
            // that gets a timer starts Asio's internal timer thread, and if
            // that context is never run its wake-up packets accumulate in the
            // completion port with no consumer (asio issue #1772; the fix is
            // not in Boost 1.92).  The old code did that once per poll slice.
            const std::chrono::steady_clock::duration left = wake - now;
            std::this_thread::sleep_for(left);
        }

        char chunk[256];
    };

    bool
    contains(const std::string& haystack, const std::string& needle)
    {
        return haystack.find(needle) != std::string::npos;
    }

    // Captures warn+ log lines into `buffer` for the lifetime of the object.
    class LogCapture
    {
    public:
        explicit LogCapture(std::ostringstream& buffer)
        {
            sink_ = boost::make_shared<
                boost::log::sinks::synchronous_sink<
                    boost::log::sinks::text_ostream_backend>>();
            sink_->locked_backend()->add_stream(
                boost::shared_ptr<std::ostream>(&buffer, boost::null_deleter()));
            sink_->set_filter(
                boost::log::expressions::attr<dqvn::Severity>("Severity")
                >= dqvn::Severity::warn);
            boost::log::core::get()->add_sink(sink_);
        }

        ~LogCapture()
        {
            boost::log::core::get()->remove_sink(sink_);
        }

    private:
        boost::shared_ptr<boost::log::sinks::synchronous_sink<
            boost::log::sinks::text_ostream_backend>> sink_;
    };

    // Records what each frame's callback saw, in the order the frames were
    // handed to the queue.
    struct WriteLog
    {
        struct Result {
            bool called = false;
            boost::system::error_code ec;
        };

        std::vector<Result> results;

        // Return a callback that records into slot `i`.
        dqvn::WriteQueue::WriteCallback slot(std::size_t i)
        {
            results.resize(i + 1);
            return [this, i](const boost::system::error_code& ec, std::size_t) {
                results[i].called = true;
                results[i].ec = ec;
            };
        }
    };
}

class WriteQueueSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(WriteQueueSuite);
    CPPUNIT_TEST(testFramesWrittenInOrder);
    CPPUNIT_TEST(testFrameQueuedFromAWriteCallback);
    CPPUNIT_TEST(testFrameForClosedSocketIsDropped);
    CPPUNIT_TEST(testClearDiscardsQueuedFrames);
    CPPUNIT_TEST(testWriteFailureReportedToQueuedFrames);
    CPPUNIT_TEST(testWriteFailureReportedInCallOrder);
    CPPUNIT_TEST(testFailedFrameReportedBeforeQueuedSenders);
    CPPUNIT_TEST(testByteBudgetDiscardsNewestFrame);
    CPPUNIT_TEST(testFrameCapDiscardsNewestFrame);
    CPPUNIT_TEST(testQueueAcceptsFramesAgainAfterDraining);
    CPPUNIT_TEST_SUITE_END();

public:
    void testFramesWrittenInOrder();
    void testFrameQueuedFromAWriteCallback();
    void testFrameForClosedSocketIsDropped();
    void testClearDiscardsQueuedFrames();
    void testWriteFailureReportedToQueuedFrames();
    void testWriteFailureReportedInCallOrder();
    void testFailedFrameReportedBeforeQueuedSenders();
    void testByteBudgetDiscardsNewestFrame();
    void testFrameCapDiscardsNewestFrame();
    void testQueueAcceptsFramesAgainAfterDraining();
};

CPPUNIT_TEST_SUITE_REGISTRATION(WriteQueueSuite);

void
WriteQueueSuite::testFramesWrittenInOrder()
{
    SocketPair pair;
    auto sock = std::make_shared<tcp::socket>(std::move(pair.client));
    auto queue = std::make_shared<dqvn::WriteQueue>();
    WriteLog log;

    // Three frames handed over back to back, with the loop not running: the
    // first starts writing, the other two wait their turn.
    queue->send(sock, "one\n", log.slot(0));
    queue->send(sock, "two\n", log.slot(1));
    queue->send(sock, "three\n", log.slot(2));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), queue->size());

    pair.io.run();

    CPPUNIT_ASSERT(queue->empty());
    LineReader reader(pair.server);
    CPPUNIT_ASSERT_EQUAL(std::string("one"), reader.next());
    CPPUNIT_ASSERT_EQUAL(std::string("two"), reader.next());
    CPPUNIT_ASSERT_EQUAL(std::string("three"), reader.next());

    for (const WriteLog::Result& r : log.results) {
        CPPUNIT_ASSERT_MESSAGE("frame callback ran", r.called);
        CPPUNIT_ASSERT_MESSAGE("write succeeded: " + r.ec.message(),
                               !r.ec);
    }
}

// A frame handed over from inside another frame's callback -- the shape the
// relay and keepalive paths have -- still waits for its turn.
void
WriteQueueSuite::testFrameQueuedFromAWriteCallback()
{
    SocketPair pair;
    auto sock = std::make_shared<tcp::socket>(std::move(pair.client));
    auto queue = std::make_shared<dqvn::WriteQueue>();
    WriteLog log;

    queue->send(sock, "first\n",
                [&queue, &sock, &log](const boost::system::error_code& ec,
                                      std::size_t) {
                    CPPUNIT_ASSERT(!ec);
                    log.slot(0)(ec, 0);
                    queue->send(sock, "second\n", log.slot(1));
                    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                                         queue->size());
                });

    pair.io.run();

    CPPUNIT_ASSERT(queue->empty());
    LineReader reader(pair.server);
    CPPUNIT_ASSERT_EQUAL(std::string("first"), reader.next());
    CPPUNIT_ASSERT_EQUAL(std::string("second"), reader.next());
    CPPUNIT_ASSERT(log.results[0].called);
    CPPUNIT_ASSERT(log.results[1].called);
}

void
WriteQueueSuite::testFrameForClosedSocketIsDropped()
{
    auto queue = std::make_shared<dqvn::WriteQueue>();
    WriteLog log;

    // No socket at all.
    queue->send(nullptr, "nowhere\n", log.slot(0));
    CPPUNIT_ASSERT_MESSAGE("frame reported, not queued", log.results[0].called);
    CPPUNIT_ASSERT_EQUAL(boost::system::error_code(
                             boost::asio::error::not_connected),
                         log.results[0].ec);
    CPPUNIT_ASSERT(queue->empty());

    // A socket that has been closed.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto sock = std::make_shared<tcp::socket>(io);
    sock->open(tcp::v4());
    sock->close();
    queue->send(sock, "gone\n", log.slot(1));
    CPPUNIT_ASSERT_MESSAGE("frame reported, not queued", log.results[1].called);
    CPPUNIT_ASSERT_EQUAL(boost::system::error_code(
                             boost::asio::error::not_connected),
                         log.results[1].ec);
    CPPUNIT_ASSERT(queue->empty());
}

void
WriteQueueSuite::testClearDiscardsQueuedFrames()
{
    SocketPair pair;
    auto sock = std::make_shared<tcp::socket>(std::move(pair.client));
    auto queue = std::make_shared<dqvn::WriteQueue>();
    WriteLog log;

    queue->send(sock, "kept\n", log.slot(0));
    queue->send(sock, "dropped-a\n", log.slot(1));
    queue->send(sock, "dropped-b\n", log.slot(2));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), queue->size());

    queue->clear();

    // The frame already being written is untouched; the two behind it are
    // reported as aborted.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), queue->size());
    CPPUNIT_ASSERT_MESSAGE("queued frame reported", log.results[1].called);
    CPPUNIT_ASSERT_MESSAGE("queued frame reported", log.results[2].called);
    CPPUNIT_ASSERT_EQUAL(boost::system::error_code(
                             boost::asio::error::operation_aborted),
                         log.results[1].ec);
    CPPUNIT_ASSERT_EQUAL(boost::system::error_code(
                             boost::asio::error::operation_aborted),
                         log.results[2].ec);

    pair.io.run();

    CPPUNIT_ASSERT(queue->empty());
    LineReader reader(pair.server);
    CPPUNIT_ASSERT_EQUAL(std::string("kept"), reader.next());
    CPPUNIT_ASSERT_MESSAGE("kept frame written", !log.results[0].ec);
}

// A write that fails takes the frames queued behind it with it: the socket is
// unusable, so each caller is told rather than left waiting.
void
WriteQueueSuite::testWriteFailureReportedToQueuedFrames()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();

    // Open but not connected: the write fails as soon as it is attempted.
    auto sock = std::make_shared<tcp::socket>(io);
    sock->open(tcp::v4());

    auto queue = std::make_shared<dqvn::WriteQueue>();
    WriteLog log;
    queue->send(sock, "one\n", log.slot(0));
    queue->send(sock, "two\n", log.slot(1));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), queue->size());

    io.run();

    CPPUNIT_ASSERT(queue->empty());
    CPPUNIT_ASSERT_MESSAGE("first frame reported", log.results[0].called);
    CPPUNIT_ASSERT_MESSAGE("queued frame reported", log.results[1].called);
    CPPUNIT_ASSERT_MESSAGE("first frame failed: " + log.results[0].ec.message(),
                           log.results[0].ec);
    CPPUNIT_ASSERT_MESSAGE("queued frame failed", log.results[1].ec);
}

// A failed write takes the frames queued behind it, and it is reported in call
// order: the frame that failed comes before the frames behind it.  The order
// matters because the owner of the failed frame reacts to the failure -- a
// connection closes its socket -- and the callers of the frames behind it must
// not be told of a failure before the frame ahead of theirs is.
void
WriteQueueSuite::testWriteFailureReportedInCallOrder()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();

    // Open but not connected: the write fails as soon as it is attempted.
    auto sock = std::make_shared<tcp::socket>(io);
    sock->open(tcp::v4());

    auto queue = std::make_shared<dqvn::WriteQueue>();
    std::vector<int> order;

    queue->send(sock, "one\n",
                [&order](const boost::system::error_code& ec, std::size_t) {
                    CPPUNIT_ASSERT(ec);
                    order.push_back(1);
                });
    queue->send(sock, "two\n",
                [&order](const boost::system::error_code& ec, std::size_t) {
                    CPPUNIT_ASSERT(ec);
                    order.push_back(2);
                });
    queue->send(sock, "three\n",
                [&order](const boost::system::error_code& ec, std::size_t) {
                    CPPUNIT_ASSERT(ec);
                    order.push_back(3);
                });
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), queue->size());

    io.run();

    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), order.size());
    CPPUNIT_ASSERT_EQUAL(1, order[0]);
    CPPUNIT_ASSERT_EQUAL(2, order[1]);
    CPPUNIT_ASSERT_EQUAL(3, order[2]);
}

// The consequence of that order: an owner that closes the socket from the
// failed frame's callback has closed it before the callers of the frames
// behind it run, so a frame one of them sends now is dropped rather than armed
// on a socket that cannot write.
void
WriteQueueSuite::testFailedFrameReportedBeforeQueuedSenders()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();

    // Open but not connected: the write fails as soon as it is attempted.
    auto sock = std::make_shared<tcp::socket>(io);
    sock->open(tcp::v4());

    auto queue = std::make_shared<dqvn::WriteQueue>();
    bool failed_frame_told = false;
    bool queued_frame_told = false;
    bool queued_send_dropped = false;

    // The owner of the failed frame reacts the way a connection does: it closes
    // the socket.
    queue->send(sock, "one\n",
                [&sock, &failed_frame_told](const boost::system::error_code& ec,
                                            std::size_t) {
                    CPPUNIT_ASSERT(ec);
                    failed_frame_told = true;
                    boost::system::error_code ignored;
                    sock->close(ignored);
                    CPPUNIT_ASSERT_MESSAGE("socket closed: " + ignored.message(),
                                           !ignored);
                });

    queue->send(sock, "two\n",
                [&queue, &sock, &failed_frame_told, &queued_frame_told,
                 &queued_send_dropped](const boost::system::error_code& ec,
                                       std::size_t) {
                    CPPUNIT_ASSERT(ec);
                    CPPUNIT_ASSERT_MESSAGE("failed frame's caller runs first",
                                           failed_frame_told);
                    queued_frame_told = true;

                    // The socket is already closed, so this frame is dropped
                    // here and now instead of being written.
                    queue->send(sock, "three\n",
                                [&queued_send_dropped](
                                    const boost::system::error_code& drop_ec,
                                    std::size_t) {
                                    queued_send_dropped = true;
                                    CPPUNIT_ASSERT_EQUAL(
                                        boost::system::error_code(
                                            boost::asio::error::not_connected),
                                        drop_ec);
                                });
                });

    io.run();

    CPPUNIT_ASSERT(failed_frame_told);
    CPPUNIT_ASSERT(queued_frame_told);
    CPPUNIT_ASSERT(queued_send_dropped);
    CPPUNIT_ASSERT(queue->empty());
}

// A frame that would take the queue past its byte budget is dropped, not
// buffered: the peer is not reading what is already queued.  The frame is
// reported to its caller, counted, and logged at warn level, and the frames
// already queued are unaffected.
void
WriteQueueSuite::testByteBudgetDiscardsNewestFrame()
{
    SocketPair pair;
    auto sock = std::make_shared<tcp::socket>(std::move(pair.client));

    // Room for two 10-byte frames, and no more.
    auto queue = std::make_shared<dqvn::WriteQueue>(20, 100);
    WriteLog log;

    std::ostringstream log_buf;
    {
        LogCapture capture(log_buf);

        queue->send(sock, "aaaaaaaaa\n", log.slot(0));   // 10 bytes
        queue->send(sock, "bbbbbbbbb\n", log.slot(1));   // 10 bytes
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(20), queue->bytes());
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), queue->discarded());

        // The third would make 30 bytes: dropped.
        queue->send(sock, "ccccccccc\n", log.slot(2));
        CPPUNIT_ASSERT_MESSAGE("over-budget frame reported",
                               log.results[2].called);
        CPPUNIT_ASSERT_EQUAL(
            boost::system::error_code(boost::asio::error::no_buffer_space),
            log.results[2].ec);
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), queue->discarded());
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(20), queue->bytes());

        // And again: each dropped frame is counted.
        queue->send(sock, "ddddddddd\n", log.slot(3));
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), queue->discarded());

        pair.io.run();
    }

    // What was accepted is written, in order, and nothing of the dropped
    // frames reaches the peer.
    CPPUNIT_ASSERT(queue->empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), queue->bytes());
    LineReader reader(pair.server);
    CPPUNIT_ASSERT_EQUAL(std::string("aaaaaaaaa"), reader.next());
    CPPUNIT_ASSERT_EQUAL(std::string("bbbbbbbbb"), reader.next());

    CPPUNIT_ASSERT_MESSAGE("discard logged at warn level: " + log_buf.str(),
                           contains(log_buf.str(), "discarding a frame"));
    CPPUNIT_ASSERT_MESSAGE("discard count logged",
                           contains(log_buf.str(), "discarded on this connection"));
    CPPUNIT_ASSERT_MESSAGE("queued frames were written", !log.results[0].ec);
    CPPUNIT_ASSERT_MESSAGE("queued frames were written", !log.results[1].ec);
}

// The frame cap bounds the queue the same way the byte budget does, which is
// what keeps a stream of tiny frames from growing the queue without limit.
void
WriteQueueSuite::testFrameCapDiscardsNewestFrame()
{
    SocketPair pair;
    auto sock = std::make_shared<tcp::socket>(std::move(pair.client));

    // Room for two frames of any size.
    auto queue = std::make_shared<dqvn::WriteQueue>(1024 * 1024, 2);
    WriteLog log;

    queue->send(sock, "one\n", log.slot(0));
    queue->send(sock, "two\n", log.slot(1));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), queue->size());

    queue->send(sock, "three\n", log.slot(2));
    CPPUNIT_ASSERT_MESSAGE("frame over the cap reported",
                           log.results[2].called);
    CPPUNIT_ASSERT_EQUAL(
        boost::system::error_code(boost::asio::error::no_buffer_space),
        log.results[2].ec);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), queue->discarded());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), queue->size());

    pair.io.run();

    CPPUNIT_ASSERT(queue->empty());
    LineReader reader(pair.server);
    CPPUNIT_ASSERT_EQUAL(std::string("one"), reader.next());
    CPPUNIT_ASSERT_EQUAL(std::string("two"), reader.next());
}

// Dropping a frame does not poison the queue: once the peer catches up, frames
// are accepted again (and the running count of discards is kept).
void
WriteQueueSuite::testQueueAcceptsFramesAgainAfterDraining()
{
    SocketPair pair;
    auto sock = std::make_shared<tcp::socket>(std::move(pair.client));
    auto queue = std::make_shared<dqvn::WriteQueue>(16, 2);
    WriteLog log;

    // Fill the queue and overflow it while nothing has been written yet.
    queue->send(sock, "one\n", log.slot(0));
    queue->send(sock, "two\n", log.slot(1));
    queue->send(sock, "three\n", log.slot(2));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), queue->discarded());

    pair.io.run();
    CPPUNIT_ASSERT(queue->empty());

    // Drained: the same queue accepts and writes again.
    queue->send(sock, "four\n", log.slot(3));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), queue->discarded());
    pair.io.run();

    LineReader reader(pair.server);
    CPPUNIT_ASSERT_EQUAL(std::string("one"), reader.next());
    CPPUNIT_ASSERT_EQUAL(std::string("two"), reader.next());
    CPPUNIT_ASSERT_EQUAL(std::string("four"), reader.next());
    CPPUNIT_ASSERT_MESSAGE("frame accepted after draining", !log.results[3].ec);
}
