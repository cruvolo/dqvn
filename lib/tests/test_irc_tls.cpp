// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the IRC client's TLS transport (mode "noauth") and the
// "off" mode regression guard.  The client and the mock server share one
// io_context on loopback; the mock server encrypts with a generated,
// self-signed certificate, so no external server or certificate file is used.

#include "IrcClient.h"
#include "Platform.h"

#include "mock_irc_server.h"
#include "test_support.h"

#include <Log.h>

#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <boost/asio/error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <cppunit/extensions/HelperMacros.h>

using dqvn::IrcClient;
using dqvn::IrcStreamConfig;
using dqvn::IrcTlsMode;

namespace
{

const std::chrono::milliseconds kTimeout(1000);

bool
pump_until(boost::asio::io_context& io,
           std::chrono::milliseconds ms,
           const std::function<bool()>& done)
{
    const std::chrono::milliseconds step(10);
    for (std::chrono::milliseconds waited(0); waited <= ms; waited += step) {
        if (done())
            return true;
        io.restart();
        io.run_for(step);
        io.stop();
    }
    return done();
}

bool
contains(const std::vector<std::string>& lines, const std::string& needle)
{
    for (const std::string& line : lines) {
        if (line.find(needle) != std::string::npos)
            return true;
    }
    return false;
}

bool
wait_for_received(boost::asio::io_context& io,
                  const MockIrcServer& server,
                  const std::string& needle)
{
    return pump_until(io, kTimeout, [&server, &needle] {
        return contains(server.received, needle);
    });
}

bool
wait_for_connected(boost::asio::io_context& io, const IrcClient& client)
{
    return pump_until(io, kTimeout, [&client] {
        return client.connected();
    });
}

IrcClient::Config
client_config(uint16_t port, IrcTlsMode tls)
{
    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = port;
    cfg.nick = "tester";
    cfg.channel = "#test";
    cfg.tls = tls;
    cfg.reconnect_delay = std::chrono::milliseconds(50);
    cfg.reconnect_max_delay = std::chrono::milliseconds(50);
    return cfg;
}

} // namespace

class IrcTlsSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(IrcTlsSuite);
    CPPUNIT_TEST(testConfigValidationTls);
    CPPUNIT_TEST(testPlainModeUnchanged);
    CPPUNIT_TEST(testNoAuthConnectsAndRegisters);
    CPPUNIT_TEST(testNoAuthAcceptsUntrustedAndExpiredCert);
    CPPUNIT_TEST(testNoAuthQuitIsOrderly);
    CPPUNIT_TEST(testConnectDeadlineOnStalledConnect);
    CPPUNIT_TEST(testNoAuthHandshakeTimeout);
    CPPUNIT_TEST(testSystemCaCertificatesNonEmpty);
    CPPUNIT_TEST_SUITE_END();

public:
    void testConfigValidationTls();
    void testPlainModeUnchanged();
    void testNoAuthConnectsAndRegisters();
    void testNoAuthAcceptsUntrustedAndExpiredCert();
    void testNoAuthQuitIsOrderly();
    void testConnectDeadlineOnStalledConnect();
    void testNoAuthHandshakeTimeout();
    void testSystemCaCertificatesNonEmpty();
};

CPPUNIT_TEST_SUITE_REGISTRATION(IrcTlsSuite);

void
IrcTlsSuite::testConfigValidationTls()
{
    IrcClient::Config cfg;
    cfg.server = "irc.test";
    cfg.nick = "tester";

    // The default is plain TCP and validates.
    CPPUNIT_ASSERT(cfg.tls == IrcTlsMode::off);
    IrcClient::validate_config(cfg);

    cfg.tls = IrcTlsMode::noauth;
    IrcClient::validate_config(cfg);

    // An enum value outside off/noauth is not a supported mode.
    cfg.tls = static_cast<IrcTlsMode>(99);
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(cfg), std::invalid_argument);

    cfg.tls = IrcTlsMode::noauth;
    cfg.tls_handshake_timeout = std::chrono::milliseconds(0);
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(cfg), std::invalid_argument);
    cfg.tls_handshake_timeout = std::chrono::milliseconds(-1);
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(cfg), std::invalid_argument);

    cfg.tls_handshake_timeout = std::chrono::milliseconds(15000);
    cfg.connect_deadline = std::chrono::milliseconds(0);
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(cfg), std::invalid_argument);
    cfg.connect_deadline = std::chrono::milliseconds(1000);
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(cfg), std::invalid_argument);
    cfg.connect_deadline = std::chrono::milliseconds(30000);
    IrcClient::validate_config(cfg);

    // Only "off" and "noauth" parse; everything else is refused.
    CPPUNIT_ASSERT_EQUAL(std::string("off"), dqvn::irc_tls_mode_to_string(IrcTlsMode::off));
    CPPUNIT_ASSERT_EQUAL(std::string("noauth"), dqvn::irc_tls_mode_to_string(IrcTlsMode::noauth));
    IrcTlsMode mode = static_cast<IrcTlsMode>(99);
    CPPUNIT_ASSERT(dqvn::irc_tls_mode_from_string("off", mode));
    CPPUNIT_ASSERT(mode == IrcTlsMode::off);
    CPPUNIT_ASSERT(dqvn::irc_tls_mode_from_string("noauth", mode));
    CPPUNIT_ASSERT(mode == IrcTlsMode::noauth);
    mode = IrcTlsMode::noauth;
    CPPUNIT_ASSERT(!dqvn::irc_tls_mode_from_string("tofu", mode));
    CPPUNIT_ASSERT(!dqvn::irc_tls_mode_from_string("ca", mode));
    CPPUNIT_ASSERT(!dqvn::irc_tls_mode_from_string("", mode));
    CPPUNIT_ASSERT(!dqvn::irc_tls_mode_from_string("OFF", mode));
    CPPUNIT_ASSERT(mode == IrcTlsMode::noauth);
}

void
IrcTlsSuite::testPlainModeUnchanged()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    script_registration(server.get(), "tester", true);

    IrcClient client(io, client_config(server->port(), IrcTlsMode::off));
    client.start();
    CPPUNIT_ASSERT(wait_for_connected(io, client));
    CPPUNIT_ASSERT(wait_for_received(io, *server, "JOIN #test"));
    CPPUNIT_ASSERT(contains(server->received, "NICK tester"));
    CPPUNIT_ASSERT(contains(server->received, "USER tester"));
    client.quit("done");
    CPPUNIT_ASSERT(pump_until(io, kTimeout, [&client] {
        return !client.connected();
    }));
}

void
IrcTlsSuite::testNoAuthConnectsAndRegisters()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn_test::TestCert cert =
        dqvn_test::make_self_signed_cert("irc.test", {"localhost"}, {"127.0.0.1"});
    auto server = std::make_shared<MockIrcServer>(io);
    server->enable_tls(cert);
    server->start();
    script_registration(server.get(), "tester", true);

    IrcClient client(io, client_config(server->port(), IrcTlsMode::noauth));
    client.start();
    CPPUNIT_ASSERT(wait_for_connected(io, client));
    CPPUNIT_ASSERT(client.connected());
    CPPUNIT_ASSERT(wait_for_received(io, *server, "JOIN #test"));
    CPPUNIT_ASSERT(contains(server->received, "NICK tester"));
    CPPUNIT_ASSERT(contains(server->received, "USER tester"));
    CPPUNIT_ASSERT_EQUAL(1, server->tls_handshakes);
    CPPUNIT_ASSERT(!server->tls_handshake_failed);

    client.quit("done");
    CPPUNIT_ASSERT(pump_until(io, kTimeout, [&client] {
        return !client.connected();
    }));
}

void
IrcTlsSuite::testNoAuthAcceptsUntrustedAndExpiredCert()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    // days = -1 produces an already-expired certificate, which noauth must
    // still accept: this mode encrypts but does not authenticate the peer.
    const dqvn_test::TestCert expired =
        dqvn_test::make_self_signed_cert("untrusted.example", {}, {}, -1);
    auto server = std::make_shared<MockIrcServer>(io);
    server->enable_tls(expired);
    server->start();
    script_registration(server.get(), "tester", true);

    IrcClient client(io, client_config(server->port(), IrcTlsMode::noauth));
    client.start();
    CPPUNIT_ASSERT(wait_for_connected(io, client));
    CPPUNIT_ASSERT(wait_for_received(io, *server, "JOIN #test"));
    CPPUNIT_ASSERT_EQUAL(1, server->tls_handshakes);
    CPPUNIT_ASSERT(!server->tls_handshake_failed);

    client.quit("done");
    CPPUNIT_ASSERT(pump_until(io, kTimeout, [&client] {
        return !client.connected();
    }));
}

void
IrcTlsSuite::testNoAuthQuitIsOrderly()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn_test::TestCert cert =
        dqvn_test::make_self_signed_cert("irc.test", {"localhost"}, {"127.0.0.1"});
    auto server = std::make_shared<MockIrcServer>(io);
    server->enable_tls(cert);
    server->start();
    script_registration(server.get(), "tester", true);

    IrcClient client(io, client_config(server->port(), IrcTlsMode::noauth));
    client.start();
    CPPUNIT_ASSERT(wait_for_connected(io, client));

    client.quit("bye");
    CPPUNIT_ASSERT(wait_for_received(io, *server, "QUIT :bye"));
    CPPUNIT_ASSERT(pump_until(io, std::chrono::milliseconds(2000),
                              [&client, &server] {
                                  return !client.connected() && server->eof_seen;
                              }));
    CPPUNIT_ASSERT(server->eof_seen);
    CPPUNIT_ASSERT_EQUAL(0, server->read_errors);
}

void
IrcTlsSuite::testConnectDeadlineOnStalledConnect()
{
    // A listener with a backlog of one accepts two loopback connections and
    // leaves further SYNs pending until the application accepts: that is a
    // deterministic stalled connect on loopback, where a black-holed remote
    // address or the OS connect timeout cannot be relied on in CI.  Both the
    // plain-TCP and TLS streams must report timed_out at connect_deadline
    // rather than wait for the operating system's connect timeout.
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    using tcp = boost::asio::ip::tcp;

    tcp::acceptor acceptor(io);
    boost::system::error_code ec;
    const tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol(), ec);
    CPPUNIT_ASSERT(!ec);
    acceptor.bind(listen_ep, ec);
    CPPUNIT_ASSERT(!ec);
    acceptor.listen(1, ec);
    CPPUNIT_ASSERT(!ec);
    const uint16_t port = acceptor.local_endpoint(ec).port();
    CPPUNIT_ASSERT(!ec);

    struct Filler
    {
        std::shared_ptr<tcp::socket> sock;
        bool finished = false;
        boost::system::error_code error;
    };
    std::vector<std::shared_ptr<Filler>> fillers;
    const tcp::endpoint target_ep(
        boost::asio::ip::make_address("127.0.0.1"), port);
    for (int i = 0; i < 8; ++i) {
        std::shared_ptr<Filler> filler = std::make_shared<Filler>();
        filler->sock = std::make_shared<tcp::socket>(io);
        const std::shared_ptr<tcp::socket> sock = filler->sock;
        sock->async_connect(target_ep,
            [filler](const boost::system::error_code& connect_ec) {
                filler->finished = true;
                filler->error = connect_ec;
            });
        fillers.push_back(filler);
    }

    // Wait until the accept queue is full: some filler connections completed
    // and at least one is still pending.
    const bool stalled = pump_until(io, std::chrono::milliseconds(500),
                                    [&fillers] {
        int connected = 0;
        int pending = 0;
        for (const std::shared_ptr<Filler>& filler : fillers) {
            if (!filler->finished)
                ++pending;
            else if (!filler->error)
                ++connected;
        }
        return connected > 0 && pending > 0;
    });
    if (!stalled) {
        for (const std::shared_ptr<Filler>& filler : fillers) {
            boost::system::error_code close_ec;
            filler->sock->close(close_ec);
        }
        pump_until(io, std::chrono::milliseconds(500), [&fillers] {
            for (const std::shared_ptr<Filler>& filler : fillers) {
                if (!filler->finished)
                    return false;
            }
            return true;
        });
        acceptor.close(ec);
        dqvn_test::skip("could not stall a loopback connect on this platform");
        return;
    }

    tcp::resolver resolver(io);
    boost::system::error_code resolve_ec;
    const tcp::resolver::results_type endpoints =
        resolver.resolve("127.0.0.1", std::to_string(port), resolve_ec);
    CPPUNIT_ASSERT(!resolve_ec);

    const IrcTlsMode modes[] = {IrcTlsMode::off, IrcTlsMode::noauth};
    for (const IrcTlsMode mode : modes) {
        IrcStreamConfig config;
        config.host = "127.0.0.1";
        config.port = port;
        config.tls = mode;
        config.connect_deadline = std::chrono::milliseconds(150);
        config.tls_handshake_timeout = std::chrono::milliseconds(150);
        std::shared_ptr<dqvn::IrcStream> stream =
            dqvn::make_irc_stream(io, config);
        bool completed = false;
        boost::system::error_code result;
        stream->async_connect(endpoints,
            [&completed, &result](const boost::system::error_code& connect_ec) {
                completed = true;
                result = connect_ec;
            });
        const std::chrono::steady_clock::time_point started =
            std::chrono::steady_clock::now();
        std::string label = "mode " + dqvn::irc_tls_mode_to_string(mode);
        if (!pump_until(io, std::chrono::milliseconds(1500),
                        [&completed] { return completed; })) {
            stream->close();
            CPPUNIT_FAIL("connect attempt did not honour connect_deadline: " + label);
        }
        const std::chrono::milliseconds elapsed =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(label,
                                     boost::system::error_code(
                                         boost::asio::error::timed_out),
                                     result);
        CPPUNIT_ASSERT_MESSAGE(label + " completed before the deadline",
                               elapsed >= std::chrono::milliseconds(100));
        CPPUNIT_ASSERT(!stream->is_open());
        stream->close();
    }

    for (const std::shared_ptr<Filler>& filler : fillers) {
        boost::system::error_code close_ec;
        filler->sock->close(close_ec);
    }
    pump_until(io, std::chrono::milliseconds(500), [&fillers] {
        for (const std::shared_ptr<Filler>& filler : fillers) {
            if (!filler->finished)
                return false;
        }
        return true;
    });
    acceptor.close(ec);
}

void
IrcTlsSuite::testNoAuthHandshakeTimeout()
{
    // A listener that accepts TCP and never speaks leaves the TLS handshake
    // pending.  The stream must abandon that endpoint at tls_handshake_timeout
    // (bounded by connect_deadline) and report timed_out, not wait forever.
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();

    IrcStreamConfig config;
    config.host = "127.0.0.1";
    config.port = server->port();
    config.tls = IrcTlsMode::noauth;
    config.tls_handshake_timeout = std::chrono::milliseconds(100);
    config.connect_deadline = std::chrono::milliseconds(500);

    using tcp = boost::asio::ip::tcp;
    tcp::resolver resolver(io);
    boost::system::error_code resolve_ec;
    const tcp::resolver::results_type endpoints =
        resolver.resolve("127.0.0.1", std::to_string(server->port()), resolve_ec);
    CPPUNIT_ASSERT(!resolve_ec);

    std::shared_ptr<dqvn::IrcStream> stream = dqvn::make_irc_stream(io, config);
    bool completed = false;
    boost::system::error_code result;
    stream->async_connect(endpoints,
        [&completed, &result](const boost::system::error_code& connect_ec) {
            completed = true;
            result = connect_ec;
        });
    const std::chrono::steady_clock::time_point started =
        std::chrono::steady_clock::now();
    CPPUNIT_ASSERT(pump_until(io, std::chrono::milliseconds(1500),
                              [&completed] { return completed; }));
    const std::chrono::milliseconds elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started);
    CPPUNIT_ASSERT_EQUAL(boost::system::error_code(boost::asio::error::timed_out),
                         result);
    CPPUNIT_ASSERT(elapsed >= std::chrono::milliseconds(50));
    CPPUNIT_ASSERT(elapsed < std::chrono::milliseconds(1000));
    CPPUNIT_ASSERT(!stream->is_open());
    stream->close();
}

void
IrcTlsSuite::testSystemCaCertificatesNonEmpty()
{
    // The platform returns the OS trust anchors as DER blobs.  Do not assume a
    // CI image ships a bundle: an empty store is a SKIP, not a failure.
    const std::vector<std::vector<uint8_t>> anchors =
        dqvn::Platform::instance().system_ca_certificates();
    if (anchors.empty())
        dqvn_test::skip("this platform has no readable system CA trust store");

    // The blobs must be usable with libcrypto: parse each with d2i_X509() and
    // add it to a fresh verification store, exactly as a TLS context does.
    // Some anchors may be unparseable or duplicate entries already in the
    // store; require that at least one parses and is added.
    X509_STORE* store = X509_STORE_new();
    CPPUNIT_ASSERT(store != nullptr);
    std::size_t parsed = 0;
    std::size_t added = 0;
    for (const std::vector<uint8_t>& der : anchors) {
        CPPUNIT_ASSERT(!der.empty());
        const unsigned char* p = der.data();
        X509* cert = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
        if (cert == nullptr) {
            ERR_clear_error();
            continue;
        }
        ++parsed;
        if (X509_STORE_add_cert(store, cert) == 1)
            ++added;
        else
            ERR_clear_error();
        X509_free(cert);
    }
    X509_STORE_free(store);
    CPPUNIT_ASSERT(parsed > 0);
    CPPUNIT_ASSERT(added > 0);
}
