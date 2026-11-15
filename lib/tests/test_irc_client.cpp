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

#include "test_support.h"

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

// The cap on a wait for a condition that only needs the loop to run: the mock
// server and the client share one io_context on loopback, so the exchange
// completes in microseconds.  This cap is what such a test costs when the
// condition never becomes true, so tests should use the tightest one that is
// still comfortable on a loaded CI machine, and prefer a specific helper
// (wait_for_received, wait_for_received_count) over a bare pump().  The tests
// with no condition to wait on -- the ones asserting something did *not*
// happen -- pay this in full, which is what keeps it modest.
const std::chrono::milliseconds kSettleTimeout(250);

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

// The CTCP framing byte (SOH) and NUL, named so the crafted lines in the
// injection tests below read as protocol rather than as bare escapes.
const std::string kCtcpSoh(1, '\001');
const std::string kNul(1, '\0');

// True if any recorded line carries a C0 control byte (CR, LF, NUL, SOH, ESC,
// ...).  The mock strips the framing CRLF from what it records, so a control
// byte in a recorded line is one the client should never have put there.  The
// tests that use this deliberately provoke no legitimate CTCP reply, so a SOH
// would itself be a failure.
bool
any_line_has_control(const std::vector<std::string>& lines)
{
    for (const std::string& line : lines) {
        for (const char c : line) {
            if (static_cast<unsigned char>(c) < 0x20)
                return true;
        }
    }
    return false;
}

// Path to a log file inside the given scratch directory.  Each Log file-sink
// test makes its own randomized directory, so two test runs on one host never
// share a log file.
std::string
log_file_path(const dqvn_test::TempDir& dir, const std::string& name)
{
    return (dir.path() / name).string();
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
class MockIrcServer
{
public:
    explicit MockIrcServer(boost::asio::io_context& io)
        : io_(io)
        , acceptor_(io)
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

    ~MockIrcServer()
    {
        // Closing a socket only *posts* the pending read/write completion to
        // the io_context; it does not remove it, and on Windows IOCP the kernel
        // delivers it asynchronously after the close.  A completion can
        // therefore run after this object -- and the buffers its handler writes
        // into -- has been destroyed.  Clearing the lifetime token first makes
        // every handler return without touching anything (see Lifetime), so
        // such a completion is harmless.
        //
        // The loop below gives this server's own outstanding operations a
        // chance to retire while the object is still alive, so the next test
        // does not inherit them, and it counts them rather than waiting out a
        // fixed window: the wait ends as soon as the last of this server's
        // completions has run.  It is still bounded, because a completion that
        // never arrives must not hang teardown.  It runs one short slice per
        // iteration instead of running the context to empty, because another
        // MockIrcServer in the same test may hold a permanently pending accept
        // (testMultipleInstances) that a bare io_.run() would wait on forever.
        lifetime_->alive = false;

        boost::system::error_code ec;
        if (socket_)
            socket_->close(ec);
        acceptor_.close(ec);

        try {
            const std::chrono::milliseconds deadline(1000);
            const std::chrono::milliseconds slice(1);
            for (std::chrono::milliseconds waited(0);
                 lifetime_->ops_in_flight > 0 && waited < deadline;
                 waited += slice) {
                io_.restart();
                io_.run_for(slice);
                io_.stop();
            }
        } catch (...) {
        }
        io_.stop();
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

    // Connections accepted, across all connections.  A test that destroys a
    // client and then runs the handlers left queued for it counts these to
    // prove the destroyed client did not dial again.
    int connections = 0;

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
        std::shared_ptr<Lifetime> life = lifetime_;
        ++life->ops_in_flight;
        acceptor_.async_accept([this, life](const boost::system::error_code& ec,
                                            boost::asio::ip::tcp::socket socket) {
            --life->ops_in_flight;
            if (!life->alive)
                return;
            if (!ec) {
                ++connections;
                socket_ = std::make_shared<boost::asio::ip::tcp::socket>(std::move(socket));
                do_read();
            }
            if (ec != boost::asio::error::operation_aborted)
                do_accept();
        });
    }

    void do_read()
    {
        std::shared_ptr<Lifetime> life = lifetime_;
        ++life->ops_in_flight;
        socket_->async_read_some(boost::asio::buffer(chunk_),
            [this, life](const boost::system::error_code& ec, std::size_t n) {
                --life->ops_in_flight;
                if (!life->alive)
                    return;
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
        std::shared_ptr<Lifetime> life = lifetime_;
        ++life->ops_in_flight;
        boost::asio::async_write(*socket_, boost::asio::buffer(send_queue_.front()),
            [this, life](const boost::system::error_code& ec, std::size_t /*bytes*/) {
                --life->ops_in_flight;
                if (!life->alive)
                    return;
                send_queue_.pop_front();
                writing_ = false;
                if (ec)
                    return;
                if (!send_queue_.empty())
                    do_send();
            });
    }

    // Lifetime token for asynchronous handlers.  A completion handler the
    // io_context still holds for this server may run after this object is
    // gone: closing a socket only *posts* the pending read/write completion,
    // it does not remove it, and on Windows IOCP the kernel delivers it
    // asynchronously after the close.  Handlers therefore check this flag
    // first and touch nothing when it is clear.
    //
    // The in-flight count lives here, not in a member of the server, for the
    // same reason.  A handler holds this block by value, so its counter is
    // still valid when the handler runs; a counter on the server itself would
    // be written by a completion that lands after the destructor's wait has
    // expired, which is a write to freed memory -- the very failure the token
    // exists to prevent.  With the counter here, a late completion retires
    // harmlessly and the destructor's wait simply stops early.
    struct Lifetime
    {
        bool alive = true;
        int ops_in_flight = 0;
    };
    std::shared_ptr<Lifetime> lifetime_ = std::make_shared<Lifetime>();

    boost::asio::io_context& io_;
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

// Drive the loop until `done` reports true, or `ms` elapses.  The loop is
// pumped in small steps so the condition is re-checked as responses arrive
// rather than only at the end of the window, and a condition that is already
// true returns at once -- which is what makes the common case cheap.  The
// value of `ms` is therefore the cap on a failing test's wait, not its cost
// when it passes.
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

// Settle the loop briefly: run it for the short window a scripted exchange
// needs, for the tests that assert on what the client did (or did not) send
// rather than on a specific line arriving.  See kSettleTimeout.
void
settle(boost::asio::io_context& io)
{
    pump(io, kSettleTimeout);
}

// Drive the loop until the mock server has received a line containing
// `needle`, or kSettleTimeout elapses; returns whether it appeared.  The
// common case is a test waiting for one specific reply, which this returns
// from as soon as it arrives instead of waiting out a fixed window.
bool
wait_for_received(boost::asio::io_context& io,
                  const MockIrcServer& server,
                  const std::string& needle)
{
    return pump_until(io, kSettleTimeout, [&server, &needle] {
        return contains(server.received, needle);
    });
}

// As wait_for_received, for a count of lines starting with `prefix`: the tests
// that expect a message to be sent (or not sent) more than once.
bool
wait_for_received_count(boost::asio::io_context& io,
                        const MockIrcServer& server,
                        const std::string& prefix,
                        int want)
{
    return pump_until(io, kSettleTimeout, [&server, &prefix, want] {
        return count_prefix(server.received, prefix) >= want;
    });
}

// Drive the loop until the client reports itself connected, or kSettleTimeout
// elapses.  A registration completes as soon as the mock answers, so this is
// cheaper than pumping a window sized for a slow CI machine.
bool
wait_for_connected(boost::asio::io_context& io, const IrcClient& client)
{
    return pump_until(io, kSettleTimeout, [&client] {
        return client.connected();
    });
}

// Drive the loop until the client reports itself disconnected.  Used by the
// quit() test, which has to let the queued QUIT flush before the socket closes.
bool
wait_for_disconnected(boost::asio::io_context& io,
                      const IrcClient& client,
                      std::chrono::milliseconds ms)
{
    return pump_until(io, ms, [&client] {
        return !client.connected();
    });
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
    CPPUNIT_TEST(testCtcpPingRejectsCrInjection);
    CPPUNIT_TEST(testCtcpVersionRejectsBadSender);
    CPPUNIT_TEST(testCtcpPingRejectsSohAndNul);
    CPPUNIT_TEST(testPingRejectsCrInjection);
    CPPUNIT_TEST(testInboundLineWithEmbeddedCrIsDropped);
    CPPUNIT_TEST(testInboundLineWithNulIsDropped);
    CPPUNIT_TEST(testQuitReasonWithCrIsRefused);
    CPPUNIT_TEST(testSendRawAndPartRejectLineBreaks);
    CPPUNIT_TEST(testMalformedWelcomeNickIsRefused);
    CPPUNIT_TEST(testMalformedNickChangeIsIgnored);
    CPPUNIT_TEST(testNamesListRejectsMalformedChannel);
    CPPUNIT_TEST(testNamesListDropsMalformedNicks);
    CPPUNIT_TEST(testNamesListIsCapped);
    CPPUNIT_TEST(testCtcpVersionRejectsMultiTargetSender);
    CPPUNIT_TEST(testJoinWithMalformedNickOrChannelIgnored);
    CPPUNIT_TEST(testKickWithMalformedChannelDoesNotRejoin);
    CPPUNIT_TEST(testRemoteTextIsLogSafe);
    CPPUNIT_TEST(testDestroyWithReadPending);
    CPPUNIT_TEST(testDestroyWithReconnectTimerArmed);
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
    void testCtcpPingRejectsCrInjection();
    void testCtcpVersionRejectsBadSender();
    void testCtcpPingRejectsSohAndNul();
    void testPingRejectsCrInjection();
    void testInboundLineWithEmbeddedCrIsDropped();
    void testInboundLineWithNulIsDropped();
    void testQuitReasonWithCrIsRefused();
    void testSendRawAndPartRejectLineBreaks();
    void testMalformedWelcomeNickIsRefused();
    void testMalformedNickChangeIsIgnored();
    void testNamesListRejectsMalformedChannel();
    void testNamesListDropsMalformedNicks();
    void testNamesListIsCapped();
    void testCtcpVersionRejectsMultiTargetSender();
    void testJoinWithMalformedNickOrChannelIgnored();
    void testKickWithMalformedChannelDoesNotRejoin();
    void testRemoteTextIsLogSafe();
    void testDestroyWithReadPending();
    void testDestroyWithReconnectTimerArmed();
};

CPPUNIT_TEST_SUITE_REGISTRATION(IrcClientSuite);

void
IrcClientSuite::testConfigValidation()
{
    IrcClient::Config base;
    base.server = "irc.test";
    base.nick = "tester";

    CPPUNIT_ASSERT_THROW(IrcClient::validate_config([] {
                             IrcClient::Config c;
                             c.nick = "tester";
                             return c; // server empty
                         }()),
        std::invalid_argument);
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config([] {
                             IrcClient::Config c;
                             c.server = "irc.test"; // nick empty
                             return c;
                         }()),
        std::invalid_argument);
    IrcClient::Config bad_channel = base;
    bad_channel.channel = "no-leading-hash";
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(bad_channel), std::invalid_argument);
    IrcClient::Config zero_port = base;
    zero_port.port = 0;
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(zero_port), std::invalid_argument);
    IrcClient::Config spaced_nick = base;
    spaced_nick.nick = "has space";
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(spaced_nick), std::invalid_argument);
    IrcClient::Config crlf_nick = base;
    crlf_nick.nick = "bad\r\nnick";
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(crlf_nick), std::invalid_argument);
    // The realname is the trailing USER parameter, so spaces are legal; only
    // CR/LF would break out of the line.
    IrcClient::Config spaced_realname = base;
    spaced_realname.realname = "Chris Ruvolo";
    CPPUNIT_ASSERT_NO_THROW(IrcClient::validate_config(spaced_realname));
    IrcClient::Config crlf_realname = base;
    crlf_realname.realname = "bad\r\nrealname";
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(crlf_realname), std::invalid_argument);
    IrcClient::Config nul_realname = base;
    nul_realname.realname = "bad" + kNul + "realname";
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(nul_realname), std::invalid_argument);
    // user_modes and version_string are spliced into outbound commands too.
    IrcClient::Config crlf_modes = base;
    crlf_modes.user_modes = "+i\r\nQUIT";
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(crlf_modes), std::invalid_argument);
    IrcClient::Config crlf_version = base;
    crlf_version.version_string = "v1\r\nQUIT";
    CPPUNIT_ASSERT_THROW(IrcClient::validate_config(crlf_version), std::invalid_argument);

    // A valid configuration passes validation.
    CPPUNIT_ASSERT_NO_THROW(IrcClient::validate_config(base));
}

void
IrcClientSuite::testConnectRegisterJoin()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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
    pump_until(io, kSettleTimeout, [&nicklist_fired] {
        return nicklist_fired;
    });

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
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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
    wait_for_received(io, *server, "PONG :second-token");

    CPPUNIT_ASSERT(contains(server->received, "PONG"));
    CPPUNIT_ASSERT(contains(server->received, "PONG :second-token"));

    client.stop();
}

void
IrcClientSuite::testPingPong()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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
    wait_for_received(io, *server, "PONG :deadbeef");

    CPPUNIT_ASSERT(contains(server->received, "PONG :deadbeef"));

    client.stop();
}

void
IrcClientSuite::testNickList()
{
    // The 353 NAMES lines arrive with status prefixes; the callback must
    // receive the bare nicks.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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
    pump_until(io, kSettleTimeout, [&got_nicks] { return !got_nicks.empty(); });

    CPPUNIT_ASSERT(got_nicks == std::vector<std::string>({"alice", "bob", "carol"}));

    client.stop();
}

void
IrcClientSuite::testUserJoin()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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
    pump_until(io, kSettleTimeout, [&join_fired] { return join_fired; });

    CPPUNIT_ASSERT(join_fired);
    CPPUNIT_ASSERT_EQUAL(std::string("#test"), join_channel);
    CPPUNIT_ASSERT_EQUAL(std::string("alice"), join_nick);

    client.stop();
}

void
IrcClientSuite::testCtcpVersion()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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
    wait_for_received(io, *server, "NOTICE bob :\001VERSION test-irc-1.0\001");

    CPPUNIT_ASSERT(contains(server->received, "NOTICE bob :\001VERSION test-irc-1.0\001"));

    client.stop();
}

void
IrcClientSuite::testCtcpPing()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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
    wait_for_received(io, *server, "NOTICE bob :\001PING 1234567890\001");

    // The client must echo the CTCP PING token unchanged.
    CPPUNIT_ASSERT(contains(server->received, "NOTICE bob :\001PING 1234567890\001"));

    client.stop();
}

void
IrcClientSuite::testKickRejoin()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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
    wait_for_received_count(io, *server, "JOIN #test", 2);

    // Initial auto-join plus the rejoin after the kick.
    CPPUNIT_ASSERT(count_prefix(server->received, "JOIN #test") >= 2);

    client.stop();
}

void
IrcClientSuite::testUserMode()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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
    wait_for_received(io, *server, "MODE tester +i");

    CPPUNIT_ASSERT(contains(server->received, "MODE tester +i"));

    // The set_user_mode() method sends the same command on demand.
    client.set_user_mode("+w");
    wait_for_received(io, *server, "MODE tester +w");
    CPPUNIT_ASSERT(contains(server->received, "MODE tester +w"));

    client.stop();
}

void
IrcClientSuite::testDisconnectReconnect()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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

    // The closer timer above is what drives this test, so the cap has to cover
    // its 200ms plus the client's reconnect delay; the wait ends as soon as the
    // second registration lands rather than at the cap.
    pump_until(io, std::chrono::milliseconds(1500), [&server, &client] {
        return count_prefix(server->received, "NICK tester") >= 2 &&
               client.connected();
    });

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
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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

    // Wait for the reclaim the ghost's QUIT triggers.  The client's nick
    // starts out as the preferred one, so the nick alone is not a signal:
    // require the fallback NICK to have been sent *and* the reclaim to have
    // followed it.  (count_prefix matches the "NICK tester_" fallback too,
    // hence the 3.)
    pump_until(io, std::chrono::seconds(1), [&server] {
        return contains(server->received, "NICK tester_") &&
               count_prefix(server->received, "NICK tester") >= 3;
    });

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
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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

    // Wait for the successful poll: the first poll is refused and the second
    // reclaims the nick, so the server sees three "NICK tester" lines (the
    // initial one, the refused poll, and the successful one).  The third line
    // alone is not enough -- the mock answers it with the NICK change that
    // completes the reclaim -- so the client's own nick is part of the
    // condition, once the fallback registration has proved it was displaced.
    pump_until(io, std::chrono::seconds(1), [&server, &client] {
        return count_prefix(server->received, "NICK tester") >= 3 &&
               client.nick() == "tester";
    });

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
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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

    // Wait for the second connection's registration: the reconnected client
    // is on the preferred nick once the server has seen three "NICK tester"
    // lines (the first connection's refused attempt, its fallback, then the
    // second connection's success).  The nick alone is not a signal, since it
    // starts out as the preferred one.
    pump_until(io, std::chrono::milliseconds(1500), [&server] {
        return count_prefix(server->received, "NICK tester") >= 3;
    });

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
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();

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
    pump_until(io, kSettleTimeout, [&a_ready, &b_ready] {
        return a_ready && b_ready;
    });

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
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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
    wait_for_received(io, *server, "PONG :still-alive");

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
    dqvn_test::TempDir scratch("dqvn-irc-nicklen-");
    const std::string path = log_file_path(scratch, "nicklen.log");

    dqvn::Log::Config log_config;
    log_config.iso_timestamps = false;
    log_config.min_severity = dqvn::Severity::debug;
    dqvn::Log::FileSinkConfig file;
    file.path = path;
    file.auto_flush = true;     // the assertions read the file right after stop()
    log_config.file = file;
    dqvn::Log::init(log_config);

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":irc.test 005 tester NICKLEN=4 CHANTYPES=#& :are supported by this server");
        // A ping after the ISUPPORT line makes the wait deterministic: the
        // client processes lines in order on one stream, so its PONG proves
        // the 005 line (and its warning) was handled before the log is read.
        server->send("PING :nicklen-done");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester"; // 6 characters, longer than the advertised NICKLEN=4
    IrcClient client(io, cfg);
    client.start();
    CPPUNIT_ASSERT_MESSAGE("client did not process the ISUPPORT line",
                           wait_for_received(io, *server, "PONG :nicklen-done"));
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
    dqvn_test::TempDir scratch("dqvn-irc-nicklen-ok-");
    const std::string path = log_file_path(scratch, "nicklen_ok.log");

    dqvn::Log::Config log_config;
    log_config.iso_timestamps = false;
    log_config.min_severity = dqvn::Severity::debug;
    dqvn::Log::FileSinkConfig file;
    file.path = path;
    file.auto_flush = true;     // the assertions read the file right after stop()
    log_config.file = file;
    dqvn::Log::init(log_config);

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":irc.test 005 tester NICKLEN=12 CHANTYPES=#& :are supported by this server");
        // See testIsupportNicklenTooLong: the PONG proves the 005 line was
        // processed before the log is read.
        server->send("PING :nicklen-done");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester"; // 6 characters, within NICKLEN=12
    IrcClient client(io, cfg);
    client.start();
    CPPUNIT_ASSERT_MESSAGE("client did not process the ISUPPORT line",
                           wait_for_received(io, *server, "PONG :nicklen-done"));
    client.stop();

    dqvn::Log::reset();
    const std::string contents = read_file(path);

    CPPUNIT_ASSERT(contents.find("NICKLEN is 12") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("[warn]") == std::string::npos);
}

void
IrcClientSuite::testCtcpPingRejectsCrInjection()
{
    // A CTCP PING whose echoed argument carries a CR would, unanswered, let the
    // sender append a second protocol line to the client's reply -- a forged
    // PRIVMSG from this client.  The crafted line is malformed, so the client
    // must not emit the reply (nor anything else carrying the injected text).
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":evil!u@h PRIVMSG #chan :" + kCtcpSoh + "PING x\rPRIVMSG #victim :spoofed"
                     + kCtcpSoh);
        // A well-formed ping last, so the test can wait for its pong as proof
        // the crafted line above has been processed (rather than asserting on
        // nothing having happened yet).
        server->send("PING :still-alive");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.start();
    wait_for_received(io, *server, "PONG :still-alive");

    CPPUNIT_ASSERT(!contains(server->received, "spoofed"));
    CPPUNIT_ASSERT(!contains(server->received, "PRIVMSG #victim"));
    CPPUNIT_ASSERT(!any_line_has_control(server->received));
    CPPUNIT_ASSERT(contains(server->received, "PONG :still-alive"));
    CPPUNIT_ASSERT(client.connected());

    client.stop();
}

void
IrcClientSuite::testCtcpVersionRejectsBadSender()
{
    // The reply is addressed to the request's prefix, which is entirely remote
    // controlled.  A sender that is not a plausible nick (here one carrying the
    // ':' that would turn the reply's target into a trailing parameter) must
    // not be answered; an absent prefix means there is nobody to answer.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":bad:nick!u@h PRIVMSG tester :" + kCtcpSoh + "VERSION" + kCtcpSoh);
        server->send("PRIVMSG tester :" + kCtcpSoh + "VERSION" + kCtcpSoh);
        // A well-formed ping last, so the wait below proves both crafted
        // lines above have been processed.
        server->send("PING :still-alive");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.version_string = "test-irc-1.0";
    IrcClient client(io, cfg);
    client.start();
    wait_for_received(io, *server, "PONG :still-alive");

    CPPUNIT_ASSERT(!contains(server->received, "VERSION test-irc-1.0"));
    CPPUNIT_ASSERT(contains(server->received, "PONG :still-alive"));
    CPPUNIT_ASSERT(client.connected());

    client.stop();
}

void
IrcClientSuite::testCtcpPingRejectsSohAndNul()
{
    // A SOH inside the echoed argument would end the CTCP frame early within
    // the reply line, and a NUL makes the whole inbound line malformed.  Neither
    // may produce a reply, and no line the client sends may carry a NUL.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":bob!u@h PRIVMSG tester :" + kCtcpSoh + "PING a" + kCtcpSoh + "b"
                     + kCtcpSoh);
        server->send(":bob!u@h PRIVMSG tester :" + kCtcpSoh + "PING a" + kNul + "b" + kCtcpSoh);
        // A well-formed ping last, so the wait below proves both crafted lines
        // above have been processed.
        server->send("PING :still-alive");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.start();
    wait_for_received(io, *server, "PONG :still-alive");

    CPPUNIT_ASSERT(!contains(server->received, "PING a"));
    CPPUNIT_ASSERT(!any_line_has_control(server->received));
    CPPUNIT_ASSERT(contains(server->received, "PONG :still-alive"));
    CPPUNIT_ASSERT(client.connected());

    client.stop();
}

void
IrcClientSuite::testPingRejectsCrInjection()
{
    // A PING token is echoed verbatim in the PONG's trailing parameter.  One
    // that carries a CR must be refused rather than answered, or the sender
    // gets a second protocol line appended to the PONG.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send("PING :deadbeef\rQUIT");
        server->send("PING :still-alive");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.start();
    wait_for_received(io, *server, "PONG :still-alive");

    // The malformed PING is not answered; the well-formed one still is, so the
    // client is alive and answering pings as before.
    CPPUNIT_ASSERT(!contains(server->received, "deadbeef"));
    CPPUNIT_ASSERT(!any_line_has_control(server->received));
    CPPUNIT_ASSERT(contains(server->received, "PONG :still-alive"));

    client.stop();
}

void
IrcClientSuite::testInboundLineWithEmbeddedCrIsDropped()
{
    // An inbound line is one protocol message: a CR inside it is not framing and
    // no legitimate message carries one.  It is dropped whole, so nothing
    // downstream can be tempted to carry it into an outbound line.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":bob!u@h PRIVMSG tester :hello\rworld");
        server->send("PING :still-alive");
    };

    bool callback_fired = false;
    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.set_user_join_callback([&](const std::string&, const std::string&) {
        callback_fired = true;
    });
    client.start();
    wait_for_received(io, *server, "PONG :still-alive");

    CPPUNIT_ASSERT(!callback_fired);
    CPPUNIT_ASSERT(client.connected());
    CPPUNIT_ASSERT(contains(server->received, "PONG :still-alive"));

    client.stop();
}

void
IrcClientSuite::testInboundLineWithNulIsDropped()
{
    // A NUL is not legal anywhere in an IRC message; a line carrying one is
    // refused rather than parsed, so no NUL can reach a log, a callback, or an
    // outbound line.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":bob!u@h PRIVMSG tester :hel" + kNul + "lo");
        server->send("PING :still-alive");
    };

    bool callback_fired = false;
    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.set_nicklist_callback([&](const std::string&, const std::vector<std::string>&) {
        callback_fired = true;
    });
    client.start();
    wait_for_received(io, *server, "PONG :still-alive");

    CPPUNIT_ASSERT(!callback_fired);
    CPPUNIT_ASSERT(client.connected());
    CPPUNIT_ASSERT(!any_line_has_control(server->received));
    CPPUNIT_ASSERT(contains(server->received, "PONG :still-alive"));

    client.stop();
}

void
IrcClientSuite::testQuitReasonWithCrIsRefused()
{
    // quit()'s reason is a trailing parameter of QUIT.  A reason carrying a CR
    // must not be sent, but the client must still disconnect: the caller asked
    // for a quit, and refusing the reason may not turn into refusing that.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    script_registration(server.get(), "tester", false);

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.start();
    CPPUNIT_ASSERT(wait_for_connected(io, client));

    client.quit("bye\rQUIT :again");
    // quit() holds the socket open briefly so the queued QUIT can flush before
    // the close, so the wait has to cover that timer (250ms) with room to
    // spare; it ends as soon as the client reports the disconnect.
    CPPUNIT_ASSERT(wait_for_disconnected(io, client, std::chrono::seconds(1)));

    CPPUNIT_ASSERT(contains(server->received, "QUIT"));
    CPPUNIT_ASSERT(!contains(server->received, "bye"));
    CPPUNIT_ASSERT(!contains(server->received, "again"));
    CPPUNIT_ASSERT(!any_line_has_control(server->received));
    CPPUNIT_ASSERT(!client.connected());
}

void
IrcClientSuite::testSendRawAndPartRejectLineBreaks()
{
    // The public senders reject the line-break bytes outright, so a caller that
    // builds a line from remote data cannot inject one by accident.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    IrcClient::Config cfg;
    cfg.server = "irc.test";
    cfg.nick = "tester";
    IrcClient client(io, cfg);

    CPPUNIT_ASSERT_THROW(client.send_raw("PRIVMSG x :a\rb"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(client.send_raw("PRIVMSG x :a\nb"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(client.send_raw("PRIVMSG x :a" + kNul + "b"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(client.part_channel("#test", "reason\rQUIT"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(client.part_channel("#test", "reason" + kNul), std::invalid_argument);
    // send_action frames its text as CTCP, so the framing SOH is refused too.
    CPPUNIT_ASSERT_THROW(client.send_action("#test", "waves" + kCtcpSoh + "ACTION x"),
                         std::invalid_argument);

    // A reason with spaces is legal: it is a trailing parameter.
    CPPUNIT_ASSERT_NO_THROW(client.part_channel("#test", "good bye"));
    CPPUNIT_ASSERT_NO_THROW(client.part_channel("#test"));
}

void
IrcClientSuite::testMalformedWelcomeNickIsRefused()
{
    // RPL_WELCOME's first parameter is the nick this client adopts and later
    // splices into outbound commands.  A server that hands out one that is not
    // a plausible nick must not be obeyed: registration fails and the
    // connection goes away, rather than the client sending commands built from
    // the server's chosen bytes.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 bad:nick :Welcome to the Internet Relay Network");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    // A user mode and a channel are configured, so a client that adopted the
    // server's nick would go on to send "MODE bad:nick +i" and "JOIN #test";
    // neither may appear.
    cfg.user_modes = "+i";
    cfg.channel = "#test";
    cfg.reconnect_delay = std::chrono::milliseconds(5000);
    IrcClient client(io, cfg);
    client.start();
    settle(io);

    CPPUNIT_ASSERT(!client.connected());
    CPPUNIT_ASSERT(!contains(server->received, "MODE"));
    CPPUNIT_ASSERT(!contains(server->received, "JOIN"));
    CPPUNIT_ASSERT(!contains(server->received, "bad:nick"));
}

void
IrcClientSuite::testMalformedNickChangeIsIgnored()
{
    // A NICK change for our own nick arrives from the server; the new value
    // would be spliced into later commands.  A malformed one is ignored, and
    // the nick the client reports stays what it was.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":tester!u@h NICK bad:nick");
        server->send("PING :still-alive");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.start();
    wait_for_received(io, *server, "PONG :still-alive");

    CPPUNIT_ASSERT_EQUAL(std::string("tester"), client.nick());
    CPPUNIT_ASSERT(!contains(server->received, "bad:nick"));
    CPPUNIT_ASSERT(client.connected());

    client.stop();
}

void
IrcClientSuite::testNamesListRejectsMalformedChannel()
{
    // 353's channel is server-controlled and is both a map key here and a
    // command target when the client later joins.  One that is not a channel
    // (and so would inject a parameter) is refused, and no list completes.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":irc.test 353 tester = notachannel :alice bob");
        server->send(":irc.test 366 tester notachannel :End of /NAMES list.");
    };

    bool nicklist_fired = false;
    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.set_nicklist_callback([&](const std::string&, const std::vector<std::string>&) {
        nicklist_fired = true;
    });
    client.start();
    settle(io);

    CPPUNIT_ASSERT(!nicklist_fired);
    CPPUNIT_ASSERT(client.connected());

    client.stop();
}

void
IrcClientSuite::testNamesListDropsMalformedNicks()
{
    // The nick list reaches application callbacks (and, in the node, an
    // identity decoder), so a name that is not a plausible nick is dropped
    // while the legitimate names around it are kept.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    script_registration(server.get(), "tester", false);
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) == 0)
            server->send(":irc.test 001 tester :Welcome");
        else if (line.rfind("JOIN ", 0) == 0) {
            server->send(":irc.test 353 tester = #test :alice bad:nick bob");
            server->send(":irc.test 366 tester #test :End of /NAMES list.");
        }
    };

    std::vector<std::string> got_nicks;
    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.channel = "#test";
    IrcClient client(io, cfg);
    client.set_nicklist_callback([&](const std::string& /*channel*/,
                                     const std::vector<std::string>& nicks) {
        got_nicks = nicks;
    });
    client.start();
    pump_until(io, kSettleTimeout, [&got_nicks] { return !got_nicks.empty(); });

    CPPUNIT_ASSERT(got_nicks == std::vector<std::string>({"alice", "bob"}));

    client.stop();
}

void
IrcClientSuite::testNamesListIsCapped()
{
    // A server that streams 353 replies without ever sending 366 must not be
    // able to grow the client's memory without bound: the accumulated list
    // stops at the cap, and the completed list handed to the callback is that
    // bounded list.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();

    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) == 0) {
            server->send(":irc.test 001 tester :Welcome");
            return;
        }
        if (line.rfind("JOIN ", 0) != 0)
            return;
        // 60 lines of 100 names each is 6000 names, well past the 4096 cap.
        for (int block = 0; block < 60; ++block) {
            std::string names;
            for (int i = 0; i < 100; ++i) {
                if (!names.empty())
                    names += ' ';
                names += "n" + std::to_string(block * 100 + i);
            }
            server->send(":irc.test 353 tester = #test :" + names);
        }
        server->send(":irc.test 366 tester #test :End of /NAMES list.");
    };

    std::size_t got = 0;
    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.channel = "#test";
    IrcClient client(io, cfg);
    client.set_nicklist_callback([&](const std::string& /*channel*/,
                                     const std::vector<std::string>& nicks) {
        got = nicks.size();
    });
    client.start();
    pump_until(io, std::chrono::milliseconds(500), [&got] { return got != 0; });

    CPPUNIT_ASSERT_EQUAL(std::size_t(4096), got);

    client.stop();
}

void
IrcClientSuite::testCtcpVersionRejectsMultiTargetSender()
{
    // A sender carrying a ',' would turn the reply's target into a list of
    // targets, sending the CTCP reply somewhere the requester chose; one
    // carrying a space would split it into two parameters.  Neither is a nick,
    // so neither is answered.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":bob,#evil!u@h PRIVMSG tester :" + kCtcpSoh + "VERSION" + kCtcpSoh);
        server->send(":bad nick!u@h PRIVMSG tester :" + kCtcpSoh + "VERSION" + kCtcpSoh);
        // A well-formed ping last, so the wait below proves both crafted lines
        // above have been processed.
        server->send("PING :still-alive");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.version_string = "test-irc-1.0";
    IrcClient client(io, cfg);
    client.start();
    wait_for_received(io, *server, "PONG :still-alive");

    CPPUNIT_ASSERT(!contains(server->received, "VERSION test-irc-1.0"));
    CPPUNIT_ASSERT(!contains(server->received, "#evil"));
    CPPUNIT_ASSERT(client.connected());

    client.stop();
}

void
IrcClientSuite::testJoinWithMalformedNickOrChannelIgnored()
{
    // The JOIN nick reaches the application's join callback and the channel is
    // recorded, so a JOIN whose nick is not a nick, or whose channel is not a
    // channel, is ignored rather than reported.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":bad:nick!u@h JOIN :#test");
        server->send(":alice!u@h JOIN :notachannel");
        // A well-formed ping last, so the wait below proves both JOINs above
        // have been processed.
        server->send("PING :still-alive");
    };

    bool join_fired = false;
    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.set_user_join_callback([&](const std::string&, const std::string&) {
        join_fired = true;
    });
    client.start();
    wait_for_received(io, *server, "PONG :still-alive");

    CPPUNIT_ASSERT(!join_fired);
    CPPUNIT_ASSERT(client.connected());

    client.stop();
}

void
IrcClientSuite::testKickWithMalformedChannelDoesNotRejoin()
{
    // A KICK of our nick triggers a rejoin of the channel it names, and that
    // name is spliced into a JOIN.  A name that is not a channel is refused, so
    // no JOIN is queued at all.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":irc.test KICK notachannel tester :go away");
        // A well-formed ping last, so the wait below proves the KICK above has
        // been processed.
        server->send("PING :still-alive");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.kick_rejoin_delay = std::chrono::milliseconds(100);
    IrcClient client(io, cfg);
    client.start();
    wait_for_received(io, *server, "PONG :still-alive");

    // No channel was configured, so the only JOIN that could appear is the
    // rejoin this KICK would have scheduled.
    CPPUNIT_ASSERT(!contains(server->received, "JOIN"));
    CPPUNIT_ASSERT(client.connected());

    client.stop();
}

void
IrcClientSuite::testRemoteTextIsLogSafe()
{
    // Remote text reaches log records (message bodies, nicknames, channels), so
    // a byte that is not printable ASCII must be rendered as '?' rather than
    // written through: an ESC would drive terminal escapes in a console sink,
    // and CR/LF would forge or split entries in a file sink.
    dqvn_test::TempDir scratch("dqvn-irc-logsafe-");
    const std::string path = log_file_path(scratch, "logsafe.log");

    dqvn::Log::Config log_config;
    log_config.iso_timestamps = false;
    log_config.min_severity = dqvn::Severity::debug;
    dqvn::Log::FileSinkConfig file;
    file.path = path;
    log_config.file = file;
    dqvn::Log::init(log_config);

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) != 0)
            return;
        server->send(":irc.test 001 tester :Welcome");
        server->send(":bob!u@h PRIVMSG tester :\x1b[31mred\xff");
        // The embedded CR makes this line malformed: it is dropped, and the
        // drop must not put the line's text into the log either.
        server->send(":bob!u@h PRIVMSG tester :first\rsecond");
        // A well-formed ping last, so the wait below proves both crafted lines
        // above have been processed and logged.
        server->send("PING :still-alive");
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    IrcClient client(io, cfg);
    client.start();
    wait_for_received(io, *server, "PONG :still-alive");
    client.stop();

    dqvn::Log::reset();
    const std::string contents = read_file(path);

    CPPUNIT_ASSERT(contents.find('\x1b') == std::string::npos);
    CPPUNIT_ASSERT(contents.find('\xff') == std::string::npos);
    CPPUNIT_ASSERT(contents.find('\r') == std::string::npos);
    CPPUNIT_ASSERT(contents.find("?[31mred?") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("second") == std::string::npos);
}

void
IrcClientSuite::testDestroyWithReadPending()
{
    // A registered client always has a read outstanding.  Destroying it closes
    // the socket, which completes that read with an error and leaves its
    // handler queued in the io_context.  The handler runs after the client is
    // gone, so it must behave as though the read never happened: it must not
    // read the freed client's state, treat the aborted read as a disconnect, or
    // reconnect on the destroyed client's behalf.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    script_registration(server.get(), "tester", false);

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    // A short reconnect delay, so a reconnect started by a queued handler would
    // show up within the pump below.
    cfg.reconnect_delay = std::chrono::milliseconds(50);
    cfg.reconnect_max_delay = std::chrono::milliseconds(50);
    {
        IrcClient client(io, cfg);
        client.start();
        CPPUNIT_ASSERT(wait_for_connected(io, client));
        CPPUNIT_ASSERT(client.connected());
        // The client is destroyed here, with its read outstanding and the
        // handlers for this connection still queued in io.
    }

    const int connections = server->connections;
    const std::size_t lines_sent = server->received.size();
    // Long enough for the short reconnect delay above to fire if a queued
    // handler wrongly reconnected; the assertions below are on absence, so
    // this one has to be waited out rather than ended early.
    pump(io, std::chrono::milliseconds(500));

    // Nothing the destroyed client left queued may act on its behalf: no new
    // connection to the server, and nothing sent on the connection it had.
    CPPUNIT_ASSERT_EQUAL(connections, server->connections);
    CPPUNIT_ASSERT_EQUAL(lines_sent, server->received.size());
}

void
IrcClientSuite::testDestroyWithReconnectTimerArmed()
{
    // A client that has lost its connection has a reconnect timer armed.  The
    // timer's handler holds the client, and cancel() only completes the wait
    // with operation_aborted -- it stays queued.  Destroying the client before
    // that handler runs must leave it with nothing to reconnect: the handler
    // must not dial the server on behalf of the freed client.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto server = std::make_shared<MockIrcServer>(io);
    server->start();
    // The server hangs up as soon as the client registers, leaving the client
    // disconnected with its reconnect timer armed.
    server->on_line = [server = server.get()](const std::string& line) {
        if (line.rfind("NICK ", 0) == 0)
            server->close_connection();
    };

    IrcClient::Config cfg;
    cfg.server = "127.0.0.1";
    cfg.port = server->port();
    cfg.nick = "tester";
    cfg.reconnect_delay = std::chrono::seconds(1);
    cfg.reconnect_max_delay = std::chrono::seconds(1);
    {
        IrcClient client(io, cfg);
        client.start();
        // Let the registration and the server's immediate hangup land, so the
        // client is disconnected with its reconnect timer armed.
        pump_until(io, kSettleTimeout, [&client] { return !client.connected(); });
        CPPUNIT_ASSERT(!client.connected());
        // The client is destroyed here with its reconnect timer still armed.
    }

    const int connections = server->connections;
    // Well past the reconnect delay: the queued timer handler must not dial.
    // The assertion is on absence, so this window has to be waited out.
    pump(io, std::chrono::milliseconds(1500));

    CPPUNIT_ASSERT_EQUAL(connections, server->connections);
}
