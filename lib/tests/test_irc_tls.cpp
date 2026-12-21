// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the IRC client's TLS transport (mode "noauth") and the
// "off" mode regression guard.  The client and the mock server share one
// io_context on loopback; the mock server encrypts with a generated,
// self-signed certificate, so no external server or certificate file is used.

#include "IrcClient.h"

#include "mock_irc_server.h"
#include "test_support.h"

#include <Log.h>

#include <boost/asio/io_context.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <cppunit/extensions/HelperMacros.h>

using dqvn::IrcClient;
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
    CPPUNIT_TEST_SUITE_END();

public:
    void testConfigValidationTls();
    void testPlainModeUnchanged();
    void testNoAuthConnectsAndRegisters();
    void testNoAuthAcceptsUntrustedAndExpiredCert();
    void testNoAuthQuitIsOrderly();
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
