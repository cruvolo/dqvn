// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_WRITEQUEUE_H
#define DQVN_WRITEQUEUE_H

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl/stream.hpp>

#include <cstddef>
#include <deque>
#include <functional>
#include <memory>
#include <string>

namespace dqvn
{

// Serialises the frames written to one socket or TLS stream.
//
// Boost.Asio permits only one write on a socket or TLS stream at a time: a
// second async_write started while one is in flight, or a blocking write issued
// alongside a pending async one, interleaves or corrupts the stream.  A connection sends
// from several places -- a relay, a keepalive ping, a handshake reply, an
// error, a goodbye -- so those sends have to be ordered.
//
// Frames handed to the queue are written strictly in call order, one at a
// time.  A frame may be queued at any moment and in any state: it waits for
// the frames ahead of it, and a frame whose socket has already gone is dropped
// (its callback is invoked with the error) rather than dereferencing anything
// dead.  The frame's storage lives in the queue until its write completes, so
// the async_write never refers to a destroyed buffer.
//
// The socket is captured with each frame, so a frame is written to the socket
// it was queued for.  The owner keeps the queue alive by holding it in a
// shared_ptr, and keeps a frame's callback alive by capturing whatever it
// needs -- the queue holds the callback for the frame's lifetime.
template <typename Stream>
class BasicWriteQueue : public std::enable_shared_from_this<BasicWriteQueue<Stream>>
{
public:
    // Shipped defaults, matching node/client writeQueueMaxBytes and
    // writeQueueMaxFrames in config-default.jsonc.
    static constexpr std::size_t kDefaultMaxBytes = 256 * 1024;
    static constexpr std::size_t kDefaultMaxFrames = 512;

    // Invoked when a frame has been written, or when it is dropped.
    //
    // When a write fails, the frames queued behind the failed one are reported
    // in call order: the failed frame's caller is told first, then the callers
    // of the frames behind it, in queue order.  An owner that closes the
    // connection on failure has therefore closed it before those callers run.
    // (clear() is the exception: it reports the frames behind the one in flight
    // at once, while that frame's own callback waits for its write to finish.)
    using WriteCallback =
        std::function<void(const boost::system::error_code&, std::size_t)>;

    BasicWriteQueue(std::size_t max_bytes = kDefaultMaxBytes,
                    std::size_t max_frames = kDefaultMaxFrames);

    // Change the bounds.  Frames already queued are unaffected.
    void set_limits(std::size_t max_bytes, std::size_t max_frames);

    // Queue `frame` for `socket`, to be written after every frame queued
    // before it.  A null or closed socket drops the frame: `on_write` is
    // invoked with the error and nothing is written.
    //
    // A frame that would take the queue past either bound is also dropped, so
    // a peer that stops reading cannot make this grow without limit: it is
    // logged at warn level, counted in discarded(), and `on_write` is invoked
    // with no_buffer_space.  The byte budget should therefore be larger than
    // the largest frame the caller sends.
    void send(std::shared_ptr<Stream> socket,
              std::string frame,
              WriteCallback on_write = nullptr);

    // Drop every queued frame.  A write already in flight still completes and
    // its callback still runs, so an owner that closes a connection mid-write
    // is not left waiting.  The frames queued behind it are discarded, and
    // their callbacks are invoked with operation_aborted so no caller waits
    // for a frame that will never be written.
    void clear();

    // True when nothing is queued.
    bool empty() const { return frames_.empty(); }

    // Frames queued, including the one being written.
    std::size_t size() const { return frames_.size(); }

    // Bytes queued, including the frame being written.
    std::size_t bytes() const { return bytes_; }

    // Frames discarded because the queue was at its bound.  A connection that
    // has discarded frames is one whose peer is not reading; the keepalive
    // pong timeout is what closes it.
    std::size_t discarded() const { return discarded_; }

private:
    struct Frame {
        std::shared_ptr<Stream> socket;
        std::string data;
        WriteCallback on_write;
    };

    // Begin writing the frame at the front of the queue, unless one is already
    // being written or the queue is empty.
    void start_next();

    // Completion handler for the frame at the front of the queue.
    void on_written(const boost::system::error_code& ec, std::size_t n);

    std::deque<Frame> frames_;

    // True while a frame is being written (its handler is outstanding).
    bool writing_ = false;

    // Bounds on what may be queued for this socket, and what is queued now.
    std::size_t max_bytes_ = kDefaultMaxBytes;
    std::size_t max_frames_ = kDefaultMaxFrames;
    std::size_t bytes_ = 0;

    // Frames dropped because the queue was at its bound.
    std::size_t discarded_ = 0;
};

// The plain-TCP queue used by the node, OutboundConnectionManager, IrcClient's
// TCP stream and the unit tests.
using WriteQueue = BasicWriteQueue<boost::asio::ip::tcp::socket>;

// The queue for a TLS IRC stream.
using TlsWriteQueue =
    BasicWriteQueue<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>>;

// The two instantiations are compiled once, in WriteQueue.cpp; every other
// translation unit refers to them.
extern template class BasicWriteQueue<boost::asio::ip::tcp::socket>;
extern template class BasicWriteQueue<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>>;

} // namespace dqvn

#endif // DQVN_WRITEQUEUE_H
