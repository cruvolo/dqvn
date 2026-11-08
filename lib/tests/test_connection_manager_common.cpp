// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Shared helpers for the OutboundConnectionManager tests; see
// test_connection_manager_common.h for the declarations.

#include "test_connection_manager_common.h"

#include <boost/make_shared.hpp>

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
        boost::asio::io_context io;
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
        // Empty `dir` and return the path of the peer cache file inside it.
        std::string
        make_scratch_cache_path(const fs::path& dir)
        {
            fs::remove_all(dir);
            fs::create_directories(dir);
            return (dir / "peers.json").string();
        }
    }

    ScratchPeerCache::ScratchPeerCache(const std::string& name)
        : dir_(fs::temp_directory_path() / name),
          cache_(make_scratch_cache_path(dir_))
    {
    }

    ScratchPeerCache::~ScratchPeerCache()
    {
        // PeerCache writes only when one of its mutators is called, so the
        // directory can go while the cache is still alive.
        std::error_code ec;
        fs::remove_all(dir_, ec);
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
        // nodeHello_v1 requires a non-empty listeningOn list.
        nh->listeningOn = listening_on;
        nh->networkParams = nlohmann::json::object();
        nh->networkParams["name"] = "test";

        boost::system::error_code ec;
        const int64_t now = dqvn::now();
        Message msg(std::move(nh), state, "*", now + 30);
        boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
        return !ec;
    }

    bool
    serve_hello(boost::asio::ip::tcp::socket& sock, ComponentState& state)
    {
        if (!send_hello(sock, state, "ocm-test-server", {"127.0.0.1:16230"}))
            return false;

        boost::system::error_code ec;
        boost::asio::streambuf buf;
        boost::asio::read_until(sock, buf, '\n', ec);
        return !ec;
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
