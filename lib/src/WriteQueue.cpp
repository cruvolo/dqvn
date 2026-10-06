// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "WriteQueue.h"

#include <Log.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>

#include <iterator>
#include <utility>

namespace dqvn
{

void
WriteQueue::send(std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                 std::string frame,
                 WriteCallback on_write)
{
    // Nothing to write to: drop the frame rather than queue it behind a socket
    // that is not coming back.  The caller learns through its callback, just
    // as it would from a failed write.
    if (!socket || !socket->is_open()) {
        Log::debug() << "write queue: dropping a frame, the socket is closed";
        if (on_write)
            on_write(boost::asio::error::not_connected, 0);
        return;
    }

    Frame queued;
    queued.socket = std::move(socket);
    queued.data = std::move(frame);
    queued.on_write = std::move(on_write);
    frames_.push_back(std::move(queued));

    start_next();
}

void
WriteQueue::clear()
{
    // The frame being written must stay where it is: its buffer is referenced
    // by the write in flight, and its handler will pop it.  Only the frames
    // queued behind it are discarded.
    std::deque<Frame> dropped;
    if (writing_ && !frames_.empty()) {
        dropped.assign(std::make_move_iterator(frames_.begin() + 1),
                       std::make_move_iterator(frames_.end()));
        frames_.erase(frames_.begin() + 1, frames_.end());
    } else {
        dropped.swap(frames_);
    }

    // Tell each discarded frame's caller, so nobody waits for a write that
    // will not happen.
    for (Frame& f : dropped) {
        if (f.on_write)
            f.on_write(boost::asio::error::operation_aborted, 0);
    }
}

void
WriteQueue::start_next()
{
    if (writing_ || frames_.empty())
        return;

    writing_ = true;

    // The frame stays in the deque while it is written: deque never
    // invalidates a reference to an existing element, so the buffer stays
    // valid, and `self` keeps the queue (and therefore the frame and its
    // socket) alive until the write completes.
    Frame& frame = frames_.front();
    const std::shared_ptr<boost::asio::ip::tcp::socket> socket = frame.socket;
    auto self = shared_from_this();
    boost::asio::async_write(
        *socket, boost::asio::buffer(frame.data),
        [self](const boost::system::error_code& ec, std::size_t n) {
            self->on_written(ec, n);
        });
}

void
WriteQueue::on_written(const boost::system::error_code& ec, std::size_t n)
{
    writing_ = false;

    if (frames_.empty())
        return;  // cleared while this write was in flight

    Frame frame = std::move(frames_.front());
    frames_.pop_front();

    if (ec) {
        // The socket is unusable, so the frames queued behind this one cannot
        // be written either.  Report the failure to each caller so nobody is
        // left waiting for a callback that will never come; the owner is
        // expected to close the connection.
        Log::debug() << "write queue: write failed: " << ec.message();
        std::deque<Frame> dropped;
        dropped.swap(frames_);
        for (Frame& f : dropped) {
            if (f.on_write)
                f.on_write(ec, 0);
        }
    }

    if (frame.on_write)
        frame.on_write(ec, n);

    if (!ec)
        start_next();
}

} // namespace dqvn