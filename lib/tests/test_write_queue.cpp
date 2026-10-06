// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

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

#include <cstddef>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <poll.h>
#include <sys/socket.h>

#include <Log.h>
#include <WriteQueue.h>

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

        boost::asio::io_context io;
        tcp::acceptor acceptor;
        tcp::socket client;
        tcp::socket server;
    };

    // Reads '\n'-terminated lines from a socket.  The buffer is kept between
    // calls: one read can deliver several frames, and the ones after the first
    // must not be dropped.  A read that never arrives fails the test instead of
    // hanging it.
    struct LineReader
    {
        explicit LineReader(tcp::socket& s) : socket(s) {}

        std::string next(int timeout_ms = 3000)
        {
            for (;;) {
                const std::string::size_type nl = buf.find('\n');
                if (nl != std::string::npos) {
                    std::string line = buf.substr(0, nl);
                    buf.erase(0, nl + 1);
                    return line;
                }
                struct pollfd pfd;
                pfd.fd = socket.native_handle();
                pfd.events = POLLIN;
                if (::poll(&pfd, 1, timeout_ms) <= 0)
                    throw std::runtime_error("LineReader: timed out");
                char chunk[256];
                const ssize_t n = ::recv(socket.native_handle(), chunk,
                                         sizeof(chunk), 0);
                if (n <= 0)
                    throw std::runtime_error("LineReader: socket closed");
                buf.append(chunk, static_cast<std::size_t>(n));
            }
        }

        tcp::socket& socket;
        std::string buf;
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
    CPPUNIT_TEST_SUITE_END();

public:
    void testFramesWrittenInOrder();
    void testFrameQueuedFromAWriteCallback();
    void testFrameForClosedSocketIsDropped();
    void testClearDiscardsQueuedFrames();
    void testWriteFailureReportedToQueuedFrames();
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
    boost::asio::io_context io;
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
    boost::asio::io_context io;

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