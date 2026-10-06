// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_WRITEQUEUE_H
#define DQVN_WRITEQUEUE_H

#include <boost/asio/ip/tcp.hpp>

#include <cstddef>
#include <deque>
#include <functional>
#include <memory>
#include <string>

namespace dqvn
{

// Serialises the frames written to one socket.
//
// Boost.Asio permits only one write on a socket at a time: a second async_write
// started while one is in flight, or a blocking write issued alongside a
// pending async one, interleaves or corrupts the stream.  A connection sends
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
class WriteQueue : public std::enable_shared_from_this<WriteQueue>
{
public:
    // Invoked when a frame has been written, or when it is dropped.
    using WriteCallback =
        std::function<void(const boost::system::error_code&, std::size_t)>;

    // Queue `frame` for `socket`, to be written after every frame queued
    // before it.  A null or closed socket drops the frame: `on_write` is
    // invoked with the error and nothing is written.
    void send(std::shared_ptr<boost::asio::ip::tcp::socket> socket,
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

private:
    struct Frame {
        std::shared_ptr<boost::asio::ip::tcp::socket> socket;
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
};

} // namespace dqvn

#endif // DQVN_WRITEQUEUE_H