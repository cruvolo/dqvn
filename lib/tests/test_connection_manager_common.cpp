// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Shared helpers for the OutboundConnectionManager tests; see
// test_connection_manager_common.h for the declarations.

#include "test_connection_manager_common.h"

#include <boost/asio/error.hpp>
#include <boost/make_shared.hpp>

#include <cstdint>
#include <random>
#include <stdexcept>

namespace dqvn_ocm_test
{
    using namespace dqvn;

    namespace fs = std::filesystem;

    LoopbackListener::LoopbackListener()
        : acceptor_(io_)
    {
        const boost::asio::ip::tcp::endpoint listen_ep(
            boost::asio::ip::make_address("127.0.0.1"), 0);
        acceptor_.open(listen_ep.protocol());
        acceptor_.bind(listen_ep);
        acceptor_.listen(1);
        port_ = acceptor_.local_endpoint().port();
    }

    bool
    accept_with_deadline(boost::asio::ip::tcp::acceptor& acceptor,
                         boost::asio::ip::tcp::socket& sock,
                         int timeout_ms)
    {
        boost::system::error_code ec;
        acceptor.non_blocking(true, ec);
        if (ec)
            return false;

        const auto deadline = std::chrono::steady_clock::now()
                              + std::chrono::milliseconds(timeout_ms);
        while (std::chrono::steady_clock::now() < deadline) {
            acceptor.accept(sock, ec);
            if (!ec) {
                // The accepted socket is used with blocking reads and writes.
                boost::system::error_code blocking_ec;
                sock.non_blocking(false, blocking_ec);
                return true;
            }
            if (ec != boost::asio::error::would_block
                && ec != boost::asio::error::try_again) {
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return false;
    }

    bool
    wait_for_flag(const std::atomic<bool>& flag, int timeout_ms)
    {
        const auto deadline = std::chrono::steady_clock::now()
                              + std::chrono::milliseconds(timeout_ms);
        while (!flag.load() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        return flag.load();
    }

    ConnectionTestGuard::~ConnectionTestGuard()
    {
        // Release a fake-server loop first, then stop the managers: stopping a
        // manager closes its socket, which is what unblocks a server thread
        // waiting to read from it.  Closing an acceptor last covers a thread
        // still waiting to accept.
        for (std::atomic<bool>* release : releases_) {
            if (release)
                release->store(true);
        }

        for (dqvn::OutboundConnectionManager* mgr : managers_) {
            if (mgr)
                mgr->stop();
        }

        for (boost::asio::ip::tcp::acceptor* acceptor : acceptors_) {
            if (acceptor) {
                boost::system::error_code ignored;
                acceptor->close(ignored);
            }
        }
    }

    void
    ConnectionTestGuard::add(dqvn::OutboundConnectionManager& mgr)
    {
        managers_.push_back(&mgr);
    }

    void
    ConnectionTestGuard::add(boost::asio::ip::tcp::acceptor& acceptor)
    {
        acceptors_.push_back(&acceptor);
    }

    void
    ConnectionTestGuard::add(std::atomic<bool>& release)
    {
        releases_.push_back(&release);
    }

    namespace
    {
        // Ports below the ephemeral range, which starts at 32768 on Linux and
        // 49152 on macOS and Windows.  A listener bound in this range sorts
        // before one on an ephemeral port, whichever port the kernel picks for
        // that one.
        constexpr uint16_t kLowPortFloor = 20000;
        constexpr uint16_t kLowPortCeil = 30000;

        // A random port in that range, seeded from the clock and
        // std::random_device the way TempDir seeds its name, so two test runs
        // on one host start their search at different ports.
        uint16_t random_low_port()
        {
            static std::mt19937_64 engine = []() {
                std::random_device rd;
                return std::mt19937_64(rd() ^ static_cast<uint64_t>(
                    std::chrono::steady_clock::now().time_since_epoch().count()));
            }();
            std::uniform_int_distribution<uint16_t> dist(kLowPortFloor,
                                                         kLowPortCeil - 1);
            return dist(engine);
        }
    } // namespace

    LoopbackListener::LoopbackListener(LowPort)
        : acceptor_(io_)
    {
        const boost::asio::ip::address addr =
            boost::asio::ip::make_address("127.0.0.1");

        // The port a previous run of this test, another user on this host, or
        // a port range the operating system reserves (Windows excludes blocks
        // for Hyper-V and WSL, and a bind inside one fails) is skipped rather
        // than waited for: the listener only has to end up below the ephemeral
        // range, not on one particular port.  The range is scanned from a
        // random start rather than sampled, so a run only fails if no port in
        // the range can be bound.  reuse_address is deliberately not set: on
        // Windows it lets this bind take a port another process is holding,
        // which two test runs on one host must never do.
        boost::system::error_code ec;
        const uint16_t start = random_low_port();
        const uint16_t span = kLowPortCeil - kLowPortFloor;
        for (uint16_t offset = 0; offset < span; ++offset) {
            const uint16_t candidate =
                static_cast<uint16_t>(kLowPortFloor + (start - kLowPortFloor
                                                       + offset) % span);

            acceptor_.open(boost::asio::ip::tcp::v4(), ec);
            if (ec)
                throw std::runtime_error("listener: open: " + ec.message());

            ec.clear();
            acceptor_.bind(boost::asio::ip::tcp::endpoint(addr, candidate), ec);
            if (!ec)
                break;

            acceptor_.close();
        }

        if (ec)
            throw std::runtime_error("listener: bind: no free port below the "
                                     "ephemeral range: " + ec.message());

        acceptor_.listen(1, ec);
        if (ec)
            throw std::runtime_error("listener: listen: " + ec.message());

        port_ = acceptor_.local_endpoint().port();
    }

    std::string
    LoopbackListener::address() const
    {
        return "127.0.0.1:" + std::to_string(port_);
    }

    Peer
    LoopbackListener::peer() const
    {
        return Peer{boost::asio::ip::make_address("127.0.0.1"), port_};
    }

    uint16_t
    unused_loopback_port()
    {
        // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
        boost::asio::io_context& io = dqvn_test::io_context_for_test();
        boost::asio::ip::tcp::acceptor acceptor(io);
        acceptor.open(boost::asio::ip::tcp::v4());
        acceptor.bind(boost::asio::ip::tcp::endpoint(
            boost::asio::ip::make_address("127.0.0.1"), 0));
        const uint16_t port = acceptor.local_endpoint().port();
        acceptor.close();
        return port;
    }

    namespace
    {
        // The peer cache file inside a fresh scratch directory.  The TempDir
        // creates the directory atomically and uniquely, so two test runs on
        // one host (or two users) never share a path, which a fixed name under
        // the temp directory would make them do.
        std::string
        make_scratch_cache_path(const fs::path& dir)
        {
            return (dir / "peers.json").string();
        }
    }

    ScratchPeerCache::ScratchPeerCache(const std::string& name)
        : dir_(name),
          cache_(make_scratch_cache_path(dir_.path()))
    {
    }

    ComponentState
    make_state(const std::string& id)
    {
        ComponentState state(id);
        state.set_keypair(
            std::make_shared<crypto::Ed25519KeyPair>(
                crypto::Ed25519KeyPair::generate()));
        return state;
    }

    bool
    send_hello(boost::asio::ip::tcp::socket& sock,
               ComponentState& state,
               const std::string& user_agent,
               const std::vector<std::string>& listening_on)
    {
        auto nh = std::make_unique<NodeHelloPayload>();
        nh->id = state.id();
        nh->userAgent = user_agent;
        nh->publicKey = state.keypair()->public_key_pem();
        nh->publicKeyFingerprint = state.keypair()->fingerprint_wire();
        // nodeHello_v1 requires a non-empty listeningOn list and a well-formed
        // networkParams object.
        nh->listeningOn = listening_on;
        nh->networkParams = test_network_params();

        boost::system::error_code ec;
        const int64_t now = dqvn::now();
        Message msg(std::move(nh), state, "*", now + 30);
        boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
        return !ec;
    }

    bool
    serve_hello(boost::asio::ip::tcp::socket& sock, ComponentState& state,
                std::string* peer_id)
    {
        if (!send_hello(sock, state, "ocm-test-server", {"127.0.0.1:16230"}))
            return false;

        boost::system::error_code ec;
        boost::asio::streambuf buf;
        boost::asio::read_until(sock, buf, '\n', ec);
        if (ec)
            return false;

        if (peer_id != nullptr) {
            std::istream is(&buf);
            std::string line;
            std::getline(is, line);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            try {
                *peer_id = Message::deserialize(line).header().src;
            } catch (const std::exception&) {
                return false;
            }
        }
        return true;
    }

    LogCapture::LogCapture(Severity min_severity)
        : sink_(boost::make_shared<boost::log::sinks::synchronous_sink<
                    boost::log::sinks::text_ostream_backend>>())
    {
        sink_->locked_backend()->add_stream(
            boost::shared_ptr<std::ostream>(&buffer_, boost::null_deleter()));
        sink_->set_filter(
            boost::log::expressions::attr<Severity>("Severity") >= min_severity);
        boost::log::core::get()->add_sink(sink_);
    }

    LogCapture::~LogCapture()
    {
        boost::log::core::get()->remove_sink(sink_);
    }
}
