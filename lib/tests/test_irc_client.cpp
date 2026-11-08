// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::IrcClient, driven against an in-process mock IRC server
// (MockIrcServer below) that speaks just enough of RFC 2812 to script each
// scenario.  The client and the mock share one io_context, so a bounded
// io_context::run_for() drives both sides of every conversation.  Registering
// through CPPUNIT_TEST_SUITE_REGISTRATION, the suite is picked up by the driver
// in test_dqvn.cpp.

#include "IrcClient.h"

#include <Log.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <cppunit/extensions/HelperMacros.h>

using dqvn::IrcClient;

namespace
{

// Run `io` for up to `ms`, then stop it.  restart() re-arms a stopped context,
// so the helper is idempotent across repeated calls.
void
pump(boost::asio::io_context& io, std::chrono::milliseconds ms)
{
    io.restart();
    io.run_for(ms);
    io.stop();
}

// True if any received line contains `needle`.
bool
contains(const std::vector<std::string>& lines, const std::string& needle)
{
    for (const std::string& line : lines) {
        if (line.find(needle) != std::string::npos)
            return true;
    }
    return false;
}

// Count the lines that start with `prefix`.
int
count_prefix(const std::vector<std::string>& lines, const std::string& prefix)
{
    int n = 0;
    for (const std::string& line : lines) {
        if (line.rfind(prefix, 0) == 0)
            ++n;
    }
    return n;
}

// A private temp directory for the Log file-sink tests, removed and recreated
// per use (the same approach as the LogSuite tests in test_dqvn.cpp).
std::string
temp_log_dir()
{
    return (std::filesystem::temp_directory_path() / "dqvn-irc-test").string();
}

std::string
read_file(const std::string& path)
{
    std::ifstream in(path);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

// A scripted, single-port IRC server for tests.  It accepts connections (one
// at a time, re-armed so a reconnect test sees the second connection), records
// every complete line the client sends, and lets the test script reactions via
// on_line.  All I/O is serialized on the io_context it shares with the client.
class MockIrcServer : public std::enable_shared_from_this<MockIrcServer>
{
public:
    explicit MockIrcServer(boost::asio::io_context& io)
        :  acceptor_(io)
    {
        boost::system::error_code ec;
        const boost::asio::ip::tcp::endpoint ep(
            boost::asio::ip::make_address("127.0.0.1"), 0);
        acceptor_.open(ep.protocol(), ec);
        if (!ec)
            acceptor_.bind(ep, ec);
        if (!ec)
            acceptor_.listen(boost::asio::socket_base::max_listen_connections, ec);
        if (ec)
            throw boost::system::system_error(ec, "mock irc server bind");
    }

    // The dynamically-assigned port the client should connect to.
    uint16_t port() const { return acceptor_.local_endpoint().port(); }

    // Begin accepting.  The mock must be accepting before the client connects.
    void start() { do_accept(); }

    // Scripted reaction to each complete line the client sends.  May call
    // send()/close_connection().  Called only while the mock is alive.
    std::function<void(const std::string& line)> on_line;

    // Every complete line the client sent, across all connections, in order.
    std::vector<std::string> received;

    // Send a protocol line to the client (CRLF added).  Queued and written
    // serially.
    void send(const std::string& line)
    {
        if (!socket_ || !socket_->is_open())
            return;
        send_queue_.push_back(line + "\r\n");
        if (!writing_)
            do_send();
    }

    // Close the current client connection, as a server going away would.
    void close_connection()
    {
        if (socket_ && socket_->is_open()) {
            boost::system::error_code ec;
            socket_->close(ec);
        }
    }

private:
    void do_accept()
    {
        acceptor_.async_accept([this](const boost::system::error_code& ec,
                                      boost::asio::ip::tcp::socket socket) {
            if (!ec) {
                socket_ = std::make_shared<boost::asio::ip::tcp::socket>(std::move(socket));
                do_read();
            }
            if (ec != boost::asio::error::operation_aborted)
                do_accept();
        });
    }

    void do_read()
    {
        socket_->async_read_some(boost::asio::buffer(chunk_),
            [this](const boost::system::error_code& ec, std::size_t n) {
                if (ec)
                    return;
                buf_.append(chunk_.data(), n);
                std::size_t pos;
                while ((pos = buf_.find('\n')) != std::string::npos) {
                    std::string line = buf_.substr(0, pos);
                    buf_.erase(0, pos + 1);
                    if (!line.empty() && line.back() == '\r')
                        line.pop_back();
                    if (line.empty())
                        continue;
                    received.push_back(line);
                    if (on_line)
                        on_line(line);
                }
                do_read();
            });
    }

    void do_send()
    {
        if (send_queue_.empty() || !socket_ || !socket_->is_open()) {
            writing_ = false;
            return;
        }
        writing_ = true;
        boost::asio::async_write(*socket_, boost::asio::buffer(send_queue_.front()),
            [this](const boost::system::error_code& ec, std::size_t /*bytes*/) {
                send_queue_.pop_front();
                writing_ = false;
                if (ec)
                    return;
                if (!send_queue_.empty())
                    do_send();
            });
    }

    boost::asio::ip::tcp::acceptor acceptor_;
    std::shared_ptr<boost::asio::ip::tcp::socket> socket_;
    std::array<char, 4096> chunk_{};
    std::string buf_;
    std::deque<std::string> send_queue_;
    bool writing_ = false;
};

// Script the common flow: on NICK the mock sends RPL_WELCOME (001) and the
// MOTD terminator (376); when join_names is set, it answers the client's JOIN
// with a NAMES list (353) for the joined channel and RPL_ENDOFNAMES (366), as
// a real server would only after the JOIN.
void
script_registration(MockIrcServer* server, const std::string& nick, bool join_names)
{
    server->on_line = [server, nick, join_names](const std::string& line) {
        if (line.rfind("NICK ", 0) == 0) {
            server->send(":irc.test 001 " + nick + " :Welcome to the Internet Relay Network " + nick);
            server->send(":irc.test 376 " + nick + " :End of MOTD");
        } else if (join_names && line.rfind("JOIN ", 0) == 0 && line.size() > 5) {
            const std::string channel = line.substr(5);
            server->send(":irc.test 353 " + nick + " = " + channel + " :@alice bob +carol");
            server->send(":irc.test 366 " + nick + " " + channel + " :End of /NAMES list.");
        }
    };
}

} // namespace

class IrcClientSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(IrcClientSuite);
    CPPUNIT_TEST(testConfigValidation);
    CPPUNIT_TEST(testConnectRegisterJoin);
    CPPUNIT_TEST(testPingVariants);
    CPPUNIT_TEST(testPingPong);
    CPPUNIT_TEST(testNickList);
    CPPUNIT_TEST(testUserJoin);
    CPPUNIT_TEST(testCtcpVersion);
    CPPUNIT_TEST(testCtcpPing);
    CPPUNIT_TEST(testKickRejoin);
    CPPUNIT_TEST(testUserMode);
    CPPUNIT_TEST(testDisconnectReconnect);
    CPPUNIT_TEST(testNickFallbackReclaimOnQuit);
    CPPUNIT_TEST(testNickFallbackReclaimPolling);
    CPPUNIT_TEST(testNickFallbackReconnectPrefersOriginal);
    CPPUNIT_TEST(testMultipleInstances);
    CPPUNIT_TEST(testMessagesIgnored);
    CPPUNIT_TEST(testIsupportNicklenTooLong);
    CPPUNIT_TEST(testIsupportNicklenFits);
    CPPUNIT_TEST_SUITE_END();

public:
    void testConfigValidation();
    void testConnectRegisterJoin();
    void testPingVariants();
    void testPingPong();
    void testNickList();
    void testUserJoin();
    void testCtcpVersion();
    void testCtcpPing();
    void testKickRejoin();
    void testUserMode();
    void testDisconnectReconnect();
    void testNickFallbackReclaimOnQuit();
    void testNickFallbackReclaimPolling();
    void testNickFallbackReconnectPrefersOriginal();
    void testMultipleInstances();
    void testMessagesIgnored();
    void testIsupportNicklenTooLong();
    void testIsupportNicklenFits();
};

CPPUNIT_TEST_SUITE_REGISTRATION(IrcClientSuite);

void
IrcClientSuite::testConfigValidation()
{
    boost::asio::io_context io;
    IrcClient::Config base;
    base.server = "irc.test";
    base.nick = "tester";

    CPPUNIT_ASSERT_THROW(IrcClient(io, [] {
                             IrcClient::Config c;
                             c.nick = "tester";
                             return c; // server empty
                         }()),
        std::invalid_argument);
    CPPUNIT_ASSERT_THROW(IrcClient(io, [] {
                             IrcClient::Config c;
                             c.server = "irc.test"; // nick empty
                             return c;
                         }()),
        std::invalid_argument);
    IrcClient::Config bad_channel = base;
    bad_channel.channel = "no-leading-hash";
    CPPUNIT_ASSERT_THROW(IrcClient(io, bad_channel), std::invalid_argument);
    IrcClient::Config zero_port = base;
    zero_port.port = 0;
    CPPUNIT_ASSERT_THROW(IrcClient(io, zero_port), std::invalid_argument);
    IrcClient::Config spaced_nick = base;
    spaced_nick.nick = "has space";
    CPPUNIT_ASSERT_THROW(IrcClient(io, spaced_nick), std::invalid_argument);
    IrcClient::Config crlf_nick = base;
    crlf_nick.nick = "bad\r\nnick";
    CPPUNIT_ASSERT_THROW(IrcClient(io, crlf_nick), std::invalid_argument);
    // The realname is the trailing USER parameter, so spaces are legal; only
    // CR/LF would break out of the line.
    IrcClient::Config spaced_realname = base;
    spaced_realname.realname = "Chris Ruvolo";
    CPPUNIT_ASSERT_NO_THROW(IrcClient(io, spaced_realname));
    IrcClient::Config crlf_realname = base;
    crlf_realname.realname = "bad\r\nrealname";
    CPPUNIT_ASSERT_THROW(IrcClient(io, crlf_realname), std::invalid_argument);

    // A valid configuration constructs without throwing.
    CPPUNIT_ASSERT_NO_THROW(IrcClient(io, base));
}

void
IrcClientSuite::testConnectRegisterJoin()
{
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    script_registration(server.get(), "tester", true);

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.channel = "#test";

    bool nicklist_fired = false;
    std::string got_channel;
    std::vector<std::string> got_nicks;
    IrcClient client(io, cfg);
    client.set_nicklist_callback([&](const std::string& channel,
                                     const std::vector<std::string>& nicks) {
        nicklist_fired = true;
        got_channel = channel;
        got_nicks = nicks;
    });
    client.start();
    pump(io, std::chrono::seconds(1));

    CPPUNIT_ASSERT(client.connected());
    CPPUNIT_ASSERT(count_prefix(server->received, "NICK tester") == 1);
    CPPUNIT_ASSERT(contains(server->received, "USER tester"));
    CPPUNIT_ASSERT(count_prefix(server->received, "JOIN #test") >= 1);
    CPPUNIT_ASSERT(nicklist_fired);
    CPPUNIT_ASSERT_EQUAL(std::string("#test"), got_channel);
    CPPUNIT_ASSERT(got_nicks == std::vector<std::string>({"alice", "bob", "carol"}));

    client.stop();
}

void
IrcClientSuite::testPingVariants()
{
    // Exercises the no-params and trailing-param parse paths: a bare PING
    // produces a bare PONG, and a PING with a token echoes it.
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send("PING");
        server->send("PING :second-token");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.start();
    pump(io, std::chrono::seconds(1));

    CPPUNIT_ASSERT(contains(server->received, "PONG"));
    CPPUNIT_ASSERT(contains(server->received, "PONG :second-token"));

    client.stop();
}

void
IrcClientSuite::testPingPong()
{
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send("PING :deadbeef");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.start();
    pump(io, std::chrono::seconds(1));

    CPPUNIT_ASSERT(contains(server->received, "PONG :deadbeef"));

    client.stop();
}

void
IrcClientSuite::testNickList()
{
    // The 353 NAMES lines arrive with status prefixes; the callback must
    // receive the bare nicks.
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    script_registration(server.get(), "tester", true);

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.channel = "#test";

    std::vector<std::string> got_nicks;
    IrcClient client(io, cfg);
    client.set_nicklist_callback([&](const std::string& /*channel*/,
                                     const std::vector<std::string>& nicks) {
        got_nicks = nicks;
    });
    client.start();
    pump(io, std::chrono::seconds(1));

    CPPUNIT_ASSERT(got_nicks == std::vector<std::string>({"alice", "bob", "carol"}));

    client.stop();
}

void
IrcClientSuite::testUserJoin()
{
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":alice!user@host JOIN :#test");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.channel = "#test";

    bool join_fired = false;
    std::string join_channel;
    std::string join_nick;
    IrcClient client(io, cfg);
    client.set_user_join_callback([&](const std::string& channel, const std::string& nick) {
        join_fired = true;
        join_channel = channel;
        join_nick = nick;
    });
    client.start();
    pump(io, std::chrono::seconds(1));

    CPPUNIT_ASSERT(join_fired);
    CPPUNIT_ASSERT_EQUAL(std::string("#test"), join_channel);
    CPPUNIT_ASSERT_EQUAL(std::string("alice"), join_nick);

    client.stop();
}

void
IrcClientSuite::testCtcpVersion()
{
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":bob!user@host PRIVMSG tester :\001VERSION\001");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.version_string = "test-irc-1.0";
    IrcClient client(io, cfg);
    client.start();
    pump(io, std::chrono::seconds(1));

    CPPUNIT_ASSERT(contains(server->received, "NOTICE bob :\001VERSION test-irc-1.0\001"));

    client.stop();
}

void
IrcClientSuite::testCtcpPing()
{
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":bob!user@host PRIVMSG tester :\001PING 1234567890\001");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.start();
    pump(io, std::chrono::seconds(1));

    // The client must echo the CTCP PING token unchanged.
    CPPUNIT_ASSERT(contains(server->received, "NOTICE bob :\001PING 1234567890\001"));

    client.stop();
}

void
IrcClientSuite::testKickRejoin()
{
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":irc.test KICK #test tester :go away");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.channel = "#test";
    cfg.kick_rejoin_delay = std::chrono::milliseconds(100);
    IrcClient client(io, cfg);
    client.start();
    pump(io, std::chrono::seconds(1));

    // Initial auto-join plus the rejoin after the kick.
    CPPUNIT_ASSERT(count_prefix(server->received, "JOIN #test") >= 2);

    client.stop();
}

void
IrcClientSuite::testUserMode()
{
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    script_registration(server.get(), "tester", false);

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.user_modes = "+i";
    IrcClient client(io, cfg);
    client.start();
    pump(io, std::chrono::seconds(1));

    CPPUNIT_ASSERT(contains(server->received, "MODE tester +i"));

    // The set_user_mode() method sends the same command on demand.
    client.set_user_mode("+w");
    pump(io, std::chrono::milliseconds(250));
    CPPUNIT_ASSERT(contains(server->received, "MODE tester +w"));

    client.stop();
}

void
IrcClientSuite::testDisconnectReconnect()
{
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    script_registration(server.get(), "tester", false);

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.reconnect_delay = std::chrono::milliseconds(100);
    cfg.reconnect_max_delay = std::chrono::milliseconds(500);
    IrcClient client(io, cfg);
    client.start();

    // After the first registration, hang up on the client so it must reconnect.
    boost::asio::steady_timer closer(io, std::chrono::milliseconds(200));
    closer.async_wait([server](const boost::system::error_code& ec) {
        if (!ec)
            server->close_connection();
    });

    pump(io, std::chrono::milliseconds(1500));

    CPPUNIT_ASSERT(count_prefix(server->received, "NICK tester") >= 2);
    CPPUNIT_ASSERT(client.connected());

    client.stop();
}

void
IrcClientSuite::testNickFallbackReclaimOnQuit()
{
    // The preferred nick is held by a ghost (our own previous connection that
    // the server has not yet dropped).  The client registers under a fallback
    // nick, and when the ghost finally quits the client reclaims the preferred
    // nick.  The reclaim delay is left at its default (well beyond the pump
    // window) so this test proves the QUIT alone triggers the reclaim.
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();

    bool fell_back = false;
    server->on_line = [server = server.get(), &fell_back](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        const std::string nick = line.substr(5);
        if (nick == "tester" && !fell_back) {
            server->send(":irc.test 433 tester :Nickname is already in use");
        } else if (nick == "tester_" && !fell_back) {
            fell_back = true;
            server->send(":irc.test 001 tester_ :Welcome to the Internet Relay Network tester_");
            server->send(":irc.test 376 tester_ :End of MOTD");
        } else if (nick == "tester") {
            server->send(":tester_!user@host NICK tester");
        }
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.start();

    // The ghost connection is dropped 200ms in; the server broadcasts its QUIT.
    boost::asio::steady_timer ghost_quit(io, std::chrono::milliseconds(200));
    ghost_quit.async_wait([server](const boost::system::error_code& ec) {
        if (!ec)
            server->send(":tester!user@host QUIT :Ping timeout: 120 seconds");
    });

    pump(io, std::chrono::seconds(1));

    // Registration NICK, then one reclaim NICK triggered by the ghost QUIT.
    // Plus since this is a substring of the fallback nick, need to add one.
    CPPUNIT_ASSERT_EQUAL(3, count_prefix(server->received, "NICK tester"));
    CPPUNIT_ASSERT(count_prefix(server->received, "NICK tester_") == 1);
    CPPUNIT_ASSERT(client.connected());
    CPPUNIT_ASSERT_EQUAL(std::string("tester"), client.nick());

    client.stop();
}

void
IrcClientSuite::testNickFallbackReclaimPolling()
{
    // No QUIT is ever seen for the ghost, so the client must win the preferred
    // nick back through its periodic reclaim polls.  The first poll is refused
    // (the ghost is still registered); the second succeeds.
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();

    bool fell_back = false;
    int polls = 0;
    server->on_line = [server = server.get(), &fell_back, &polls](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        const std::string nick = line.substr(5);
        if (nick == "tester_" && !fell_back) {
            fell_back = true;
            server->send(":irc.test 001 tester_ :Welcome to the Internet Relay Network tester_");
            server->send(":irc.test 376 tester_ :End of MOTD");
        } else if (nick == "tester" && !fell_back) {
            server->send(":irc.test 433 tester :Nickname is already in use");
        } else if (nick == "tester") {
            ++polls;
            if (polls == 1)
                server->send(":irc.test 433 tester :Nickname is already in use");
            else
                server->send(":tester_!user@host NICK tester");
        }
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.nick_reclaim_delay = std::chrono::milliseconds(100);
    IrcClient client(io, cfg);
    client.start();
    pump(io, std::chrono::seconds(1));

    // Registration NICK plus the polling reclaim NICKs.
    CPPUNIT_ASSERT(count_prefix(server->received, "NICK tester") >= 2);
    CPPUNIT_ASSERT(count_prefix(server->received, "NICK tester_") == 1);
    CPPUNIT_ASSERT(client.connected());
    CPPUNIT_ASSERT_EQUAL(std::string("tester"), client.nick());

    client.stop();
}

void
IrcClientSuite::testNickFallbackReconnectPrefersOriginal()
{
    // After registering under a fallback nick, a disconnect and reconnect must
    // try the preferred nick again (the fallback must not have overwritten it),
    // and once it is free the client registers on it.
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();

    bool conn2 = false;
    server->on_line = [server = server.get(), &conn2](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        const std::string nick = line.substr(5);
        if (nick == "tester_" && !conn2) {
            server->send(":irc.test 001 tester_ :Welcome to the Internet Relay Network tester_");
            server->send(":irc.test 376 tester_ :End of MOTD");
        } else if (nick == "tester" && !conn2) {
            server->send(":irc.test 433 tester :Nickname is already in use");
        } else if (nick == "tester") {
            server->send(":irc.test 001 tester :Welcome to the Internet Relay Network tester");
        }
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.reconnect_delay = std::chrono::milliseconds(100);
    cfg.reconnect_max_delay = std::chrono::milliseconds(500);
    IrcClient client(io, cfg);
    client.start();

    // After the fallback registration, hang up so the client must reconnect;
    // on the second connection the preferred nick is free.
    boost::asio::steady_timer closer(io, std::chrono::milliseconds(200));
    closer.async_wait([server, &conn2](const boost::system::error_code& ec) {
        if (!ec) {
            conn2 = true;
            server->close_connection();
        }
    });

    pump(io, std::chrono::milliseconds(1500));

    // One NICK tester on each connection, and the client is back on the
    // preferred nick.
    // Plus since this is a substring of the fallback nick, need to add one.
    CPPUNIT_ASSERT_EQUAL(3, count_prefix(server->received, "NICK tester"));
    CPPUNIT_ASSERT(count_prefix(server->received, "NICK tester_") == 1);
    CPPUNIT_ASSERT(client.connected());
    CPPUNIT_ASSERT_EQUAL(std::string("tester"), client.nick());

    client.stop();
}

void
IrcClientSuite::testMultipleInstances()
{
    // Two clients, distinct nicks, each on its own mock server, sharing one
    // io_context: both must register and receive their own nick list.
    boost::asio::io_context io;

    auto server_a = std::make_shared<MockIrcServer>(io);
    server_a->start();
    script_registration(server_a.get(), "alpha", true);
    auto server_b = std::make_shared<MockIrcServer>(io);
    server_b->start();
    script_registration(server_b.get(), "bravo", true);

    IrcClient::Config cfg_a;
    cfg_a.server = "127.0.0.1";
    cfg_a.port = server_a->port();
    cfg_a.nick = "alpha";
    cfg_a.channel = "#test";

    IrcClient::Config cfg_b;
    cfg_b.server = "127.0.0.1";
    cfg_b.port = server_b->port();
    cfg_b.nick = "bravo";
    cfg_b.channel = "#test";

    bool a_ready = false;
    bool b_ready = false;
    IrcClient client_a(io, cfg_a);
    client_a.set_nicklist_callback([&](const std::string& /*channel*/,
                                       const std::vector<std::string>& nicks) {
        if (!nicks.empty())
            a_ready = true;
    });
    IrcClient client_b(io, cfg_b);
    client_b.set_nicklist_callback([&](const std::string& /*channel*/,
                                       const std::vector<std::string>& nicks) {
        if (!nicks.empty())
            b_ready = true;
    });

    client_a.start();
    client_b.start();
    pump(io, std::chrono::milliseconds(1500));

    CPPUNIT_ASSERT(a_ready);
    CPPUNIT_ASSERT(b_ready);
    CPPUNIT_ASSERT(count_prefix(server_a->received, "NICK alpha") == 1);
    CPPUNIT_ASSERT(count_prefix(server_b->received, "NICK bravo") == 1);

    client_a.stop();
    client_b.stop();
}

void
IrcClientSuite::testMessagesIgnored()
{
    // Private messages/actions are logged (info) and ignored; channel messages
    // are logged (debug) and ignored.  The client must stay healthy and keep
    // answering pings, and no join/nicklist callbacks may fire.
    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":bob!user@host PRIVMSG tester :a private hello");
        server->send(":bob!user@host PRIVMSG tester :\001ACTION waves at you\001");
        server->send(":bob!user@host PRIVMSG #test :a channel hello");
        server->send(":irc.test NOTICE tester :a private notice");
        server->send("PING :still-alive");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.channel = "#test";

    bool any_callback_fired = false;
    IrcClient client(io, cfg);
    client.set_nicklist_callback([&](const std::string&, const std::vector<std::string>&) {
        any_callback_fired = true;
    });
    client.set_user_join_callback([&](const std::string&, const std::string&) {
        any_callback_fired = true;
    });
    client.start();
    pump(io, std::chrono::seconds(1));

    CPPUNIT_ASSERT(client.connected());
    CPPUNIT_ASSERT(contains(server->received, "PONG :still-alive"));
    CPPUNIT_ASSERT(!any_callback_fired);

    client.stop();
}

void
IrcClientSuite::testIsupportNicklenTooLong()
{
    // A server advertising NICKLEN=4 must not pass silently when our nick is
    // longer (6 characters): the client logs a WARN.  Capture the log through
    // a file sink (as the LogSuite tests do) and assert on its contents.
    std::filesystem::remove_all(temp_log_dir());
    const std::string path = temp_log_dir() + "/nicklen.log";

    dqvn::Log::Config log_config;
    log_config.iso_timestamps = false;
    log_config.min_severity = dqvn::Severity::debug;
    dqvn::Log::FileSinkConfig file;
    file.path = path;
    log_config.file = file;
    dqvn::Log::init(log_config);

    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":irc.test 005 tester NICKLEN=4 CHANTYPES=#& :are supported by this server");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester"; // 6 characters, longer than the advertised NICKLEN=4
    IrcClient client(io, cfg);
    client.start();
    pump(io, std::chrono::seconds(1));
    client.stop();

    dqvn::Log::reset();
    const std::string contents = read_file(path);

    CPPUNIT_ASSERT(contents.find("NICKLEN is 4") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("[warn]") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("6 characters") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("limits nicks to 4") != std::string::npos);
}

void
IrcClientSuite::testIsupportNicklenFits()
{
    // A server advertising NICKLEN=12 comfortably fits our 6-character nick,
    // so no WARN is emitted.
    std::filesystem::remove_all(temp_log_dir());
    const std::string path = temp_log_dir() + "/nicklen_ok.log";

    dqvn::Log::Config log_config;
    log_config.iso_timestamps = false;
    log_config.min_severity = dqvn::Severity::debug;
    dqvn::Log::FileSinkConfig file;
    file.path = path;
    log_config.file = file;
    dqvn::Log::init(log_config);

    boost::asio::io_context io;
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":irc.test 005 tester NICKLEN=12 CHANTYPES=#& :are supported by this server");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester"; // 6 characters, within NICKLEN=12
    IrcClient client(io, cfg);
    client.start();
    pump(io, std::chrono::seconds(1));
    client.stop();

    dqvn::Log::reset();
    const std::string contents = read_file(path);

    CPPUNIT_ASSERT(contents.find("NICKLEN is 12") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("[warn]") == std::string::npos);
}
