// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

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

template <typename Stream>
BasicWriteQueue<Stream>::BasicWriteQueue(std::size_t max_bytes, std::size_t max_frames)
    : max_bytes_(max_bytes)
    , max_frames_(max_frames)
{
}

template <typename Stream>
void
BasicWriteQueue<Stream>::set_limits(std::size_t max_bytes, std::size_t max_frames)
{
    max_bytes_ = max_bytes;
    max_frames_ = max_frames;
}

template <typename Stream>
void
BasicWriteQueue<Stream>::send(std::shared_ptr<Stream> socket,
                              std::string frame,
                              WriteCallback on_write)
{
    // Nothing to write to: drop the frame rather than queue it behind a socket
    // that is not coming back.  The caller learns through its callback, just
    // as it would from a failed write.
    // lowest_layer() gives the underlying socket for both a plain tcp::socket
    // and an ssl::stream over one; is_open() is the liveness test for both.
    if (!socket || !socket->lowest_layer().is_open()) {
        Log::info() << "write queue: dropping a frame, the socket is closed";
        if (on_write)
            on_write(boost::asio::error::not_connected, 0);
        return;
    }

    // At the bound: the peer is not reading what we have already queued, so
    // this frame is dropped rather than buffered.  The keepalive pong timeout
    // closes such a connection; nothing here waits on it.
    if (bytes_ + frame.size() > max_bytes_ || frames_.size() >= max_frames_) {
        ++discarded_;
        Log::warn() << "write queue: discarding a frame of " << frame.size()
                    << " bytes: " << frames_.size() << " frames / " << bytes_
                    << " bytes already queued (limits " << max_frames_
                    << " frames / " << max_bytes_ << " bytes); "
                    << discarded_ << " discarded on this connection";
        if (on_write)
            on_write(boost::asio::error::no_buffer_space, 0);
        return;
    }

    Frame queued;
    queued.socket = std::move(socket);
    queued.data = std::move(frame);
    queued.on_write = std::move(on_write);
    bytes_ += queued.data.size();
    frames_.push_back(std::move(queued));

    start_next();
}

template <typename Stream>
void
BasicWriteQueue<Stream>::clear()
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

    // Whatever is left is the frame being written, if any: its bytes stay.
    bytes_ = 0;
    for (const Frame& f : frames_)
        bytes_ += f.data.size();

    // Tell each discarded frame's caller, so nobody waits for a write that
    // will not happen.
    for (Frame& f : dropped) {
        if (f.on_write)
            f.on_write(boost::asio::error::operation_aborted, 0);
    }
}

template <typename Stream>
void
BasicWriteQueue<Stream>::start_next()
{
    if (writing_ || frames_.empty())
        return;

    writing_ = true;

    // The frame stays in the deque while it is written: deque never
    // invalidates a reference to an existing element, so the buffer stays
    // valid, and `self` keeps the queue (and therefore the frame and its
    // socket) alive until the write completes.
    Frame& frame = frames_.front();
    const std::shared_ptr<Stream> socket = frame.socket;
    auto self = this->shared_from_this();
    boost::asio::async_write(
        *socket, boost::asio::buffer(frame.data),
        [self](const boost::system::error_code& ec, std::size_t n) {
            self->on_written(ec, n);
        });
}

template <typename Stream>
void
BasicWriteQueue<Stream>::on_written(const boost::system::error_code& ec, std::size_t n)
{
    writing_ = false;

    if (frames_.empty())
        return;  // cleared while this write was in flight

    Frame frame = std::move(frames_.front());
    frames_.pop_front();
    bytes_ -= frame.data.size();

    if (ec) {
        // The socket is unusable, so the frames queued behind this one cannot
        // be written either.  They are taken off the queue before any callback
        // runs, so no callback can arm a write for a frame that is about to be
        // reported as failed.
        Log::error() << "write queue: write failed: " << ec.message();
        std::deque<Frame> dropped;
        dropped.swap(frames_);
        bytes_ = 0;

        // The frame that failed comes first in call order, so its caller is
        // told first: an owner that reacts by closing the connection has closed
        // it before the callers of the frames behind it run, and a send() from
        // one of those callers then sees the closed socket rather than arming
        // a write that cannot complete.
        if (frame.on_write)
            frame.on_write(ec, n);

        // Report the failure to each caller left behind, in queue order, so
        // nobody waits for a callback that will never come; the owner is
        // expected to close the connection.
        for (Frame& f : dropped) {
            if (f.on_write)
                f.on_write(ec, 0);
        }
        return;
    }

    if (frame.on_write)
        frame.on_write(ec, n);

    start_next();
}

template class BasicWriteQueue<boost::asio::ip::tcp::socket>;
template class BasicWriteQueue<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>>;

} // namespace dqvn
