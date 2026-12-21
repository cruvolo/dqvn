// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "IrcClient.h"

#include <Log.h>
#include <libdqvn.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/connect.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <map>
#include <exception>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dqvn
{

namespace
{

// RFC 2812 limits a protocol line to 512 octets including the trailing CRLF.
constexpr size_t kMaxSendLength = 510;      // outbound payload cap
constexpr size_t kMaxLineLength = 2048;     // per-inbound-line cap (log truncated)
constexpr size_t kMaxBufferedBytes = 65536; // read-buffer cap (protocol guard)
// Cap on one channel's accumulated NAMES list, so a server that streams 353
// replies without ever sending 366 cannot grow it without bound.
constexpr size_t kMaxNicklistSize = 4096;
// Cap on the number of channels whose NAMES lists are tracked at once, so a
// server cannot grow the map by naming a new channel in each 353.
constexpr size_t kMaxNicklistChannels = 64;

// One RFC 2812 message: [ ':' prefix SPACE ] command [ params ] [ ':' trailing ].
// Trailing params (the ':'-introduced final param) may contain spaces and are
// stored whole.  All parsing is on std::string, so no input can overrun a
// buffer.
struct IrcMessage
{
    std::string prefix;
    std::string command;
    std::vector<std::string> params;
};

IrcMessage
parse_message(const std::string& line)
{
    IrcMessage msg;
    std::size_t i = 0;
    if (!line.empty() && line[0] == ':') {
        const std::size_t sp = line.find(' ');
        if (sp == std::string::npos) {
            msg.prefix = line.substr(1);
            return msg; // prefix with no command; nothing else to parse
        }
        msg.prefix = line.substr(1, sp - 1);
        i = sp + 1;
    }
    std::size_t sp = line.find(' ', i);
    msg.command = (sp == std::string::npos) ? line.substr(i) : line.substr(i, sp - i);
    i = (sp == std::string::npos) ? line.size() : sp + 1;
    while (i < line.size()) {
        if (line[i] == ':') {
            msg.params.push_back(line.substr(i + 1)); // trailing param consumes the rest
            break;
        }
        const std::size_t next = line.find(' ', i);
        if (next == std::string::npos) {
            msg.params.push_back(line.substr(i));
            break;
        }
        msg.params.push_back(line.substr(i, next - i));
        i = next + 1;
    }
    return msg;
}

// The prefix is "nick" or "nick!user@host"; return the nick part.
std::string
nick_from_prefix(const std::string& prefix)
{
    const std::size_t bang = prefix.find('!');
    return bang == std::string::npos ? prefix : prefix.substr(0, bang);
}

// Defined below, next to the other outbound-input validators; declared here
// because parse_nick_list() filters through it.
bool is_valid_nick(const std::string& nick);

// A NAMES list is space- or comma-separated nicks, each optionally carrying a
// status prefix ('@', '+', '%', '&', '~') and, on some servers, a user@host
// suffix.  Strip those and split into bare nicks.
std::vector<std::string>
parse_nick_list(const std::string& names)
{
    std::vector<std::string> result;
    std::size_t start = 0;
    while (start < names.size()) {
        while (start < names.size() && (names[start] == ' ' || names[start] == ','))
            ++start;
        std::size_t end = start;
        while (end < names.size() && names[end] != ' ' && names[end] != ',')
            ++end;
        if (end > start) {
            std::string nick = names.substr(start, end - start);
            std::size_t b = 0;
            while (b < nick.size() && (nick[b] == '@' || nick[b] == '+' || nick[b] == '%' ||
                                       nick[b] == '&' || nick[b] == '~'))
                ++b;
            const std::size_t bang = nick.find('!', b);
            if (bang != std::string::npos)
                nick = nick.substr(b, bang - b);
            else
                nick = nick.substr(b);
            // Only names that could be a nick are kept: this list reaches
            // application callbacks (and, in the node, an identity decoder),
            // so a name carrying a parameter separator, a ':' or a line break
            // is dropped rather than passed on.
            if (is_valid_nick(nick))
                result.push_back(std::move(nick));
        }
        start = end;
    }
    return result;
}

// IRC channel targets start with '#', '&', '+', or '!'.
bool
is_channel(const std::string& target)
{
    return !target.empty() && (target[0] == '#' || target[0] == '&' ||
                               target[0] == '+' || target[0] == '!');
}

// Safe param accessor: returns "" instead of reading past the vector end.
std::string
param(const std::vector<std::string>& params, std::size_t idx)
{
    return idx < params.size() ? params[idx] : std::string();
}

// Spliced into IRC commands, so identity and channel strings must be free of
// spaces and CR/LF to prevent protocol injection.
void
require_clean_text(const std::string& value, const char* what)
{
    if (value.find('\n') != std::string::npos || value.find('\r') != std::string::npos ||
        value.find(' ') != std::string::npos || value.find('\0') != std::string::npos)
        throw std::invalid_argument(std::string("IrcClient: ") + what +
                                    " must not contain spaces, NUL or CR/LF");
}

// True when `value` carries a byte that would end an outbound line early or cut
// it short: CR, LF, or NUL.  Anything spliced into a line this client sends
// must pass this check, or it can append commands of its own and forge
// messages from this client.
bool
has_line_break(const std::string& value)
{
    return value.find('\r') != std::string::npos ||
           value.find('\n') != std::string::npos ||
           value.find('\0') != std::string::npos;
}

// A nickname this client is willing to hold and to splice into outbound
// commands: nonempty, and free of the space that separates parameters, of the
// ':' that would introduce a trailing parameter, of the ',' that would turn a
// target into a list of targets, and of every control byte (CR, LF and NUL
// among them, all of which would break out of the line).  A server-assigned
// nick outside this set is refused rather than adopted, so a server can never
// steer what this client sends by choosing the nick it hands out.
bool
is_valid_nick(const std::string& nick)
{
    if (nick.empty())
        return false;
    for (const char c : nick) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7f || c == ':' || c == ',')
            return false;
    }
    return true;
}

// The prefix of a CTCP request is entirely remote-controlled: it supplies the
// nick this client would address its reply to.  A nick that would inject a
// parameter, a trailing parameter, or a line break into that reply is refused,
// and so is an empty one: with no sender there is no one to answer.
bool
ctcp_reply_target_ok(const std::string& sender)
{
    return is_valid_nick(sender);
}

// Render an untrusted string for a log record.  Every byte outside printable
// ASCII becomes '?': CR/LF would split or forge log entries, C0 controls (ESC
// among them) would drive terminal escape sequences in a console sink, and the
// C1 controls that hide inside otherwise valid multi-byte UTF-8 (U+009B CSI,
// for one) would do the same, so non-ASCII bytes go too.
std::string
log_safe(const std::string& value)
{
    std::string out;
    out.reserve(value.size());
    for (const char c : value) {
        const unsigned char u = static_cast<unsigned char>(c);
        out += (u < 0x20 || u > 0x7e) ? '?' : c;
    }
    return out;
}

} // namespace

void
IrcClient::validate_config(const Config& config)
{
    if (config.server.empty())
        throw std::invalid_argument("IrcClient: server must not be empty");
    if (config.port == 0)
        throw std::invalid_argument("IrcClient: port must be nonzero");
    if (config.nick.empty())
        throw std::invalid_argument("IrcClient: nick must not be empty");
    if (!config.channel.empty() && !is_channel(config.channel))
        throw std::invalid_argument("IrcClient: channel must start with '#', '&', '+', or '!'");
    require_clean_text(config.nick, "nick");
    require_clean_text(config.username, "username");
    require_clean_text(config.channel, "channel");
    require_clean_text(config.server, "server");
    // The realname is the trailing parameter of USER, so it may legitimately
    // contain spaces; only a line break in it would break out of the line.
    if (has_line_break(config.realname))
        throw std::invalid_argument("IrcClient: realname must not contain NUL, CR or LF");
    // These two are spliced into outbound commands as well: user_modes into
    // MODE and version_string into the CTCP VERSION reply, whose string is a
    // trailing parameter and so may contain spaces.
    if (has_line_break(config.user_modes))
        throw std::invalid_argument("IrcClient: user_modes must not contain NUL, CR or LF");
    if (has_line_break(config.version_string))
        throw std::invalid_argument("IrcClient: version_string must not contain NUL, CR or LF");
    if (config.tls != IrcTlsMode::off && config.tls != IrcTlsMode::noauth)
        throw std::invalid_argument("IrcClient: tls mode must be \"off\" or \"noauth\"");
    if (config.tls_handshake_timeout <= std::chrono::milliseconds(0))
        throw std::invalid_argument("IrcClient: tls_handshake_timeout must be positive");
    if (config.connect_deadline <= std::chrono::milliseconds(0))
        throw std::invalid_argument("IrcClient: connect_deadline must be positive");
    if (config.connect_deadline < config.tls_handshake_timeout)
        throw std::invalid_argument("IrcClient: connect_deadline must not be shorter than tls_handshake_timeout");
}

IrcClient::IrcClient(boost::asio::io_context& io, const Config& config)
    : io_(io)
    , config_(config)
    , resolver_(io)
    , timer_(io)
    , close_timer_(io)
    , reclaim_timer_(io)
    , current_nick_(config.nick)
    , original_nick_(config.nick)
    , current_backoff_(config.reconnect_delay)
    , kick_rejoin_backoff_(config.kick_rejoin_delay)
{
    validate_config(config_);
    if (config_.version_string.empty())
        config_.version_string = std::string(library_name()) + " " + library_version();
    if (config_.username.empty())
        config_.username = config_.nick;
    if (config_.realname.empty())
        config_.realname = config_.nick;
}

IrcClient::~IrcClient()
{
    // Clear the lifetime token first: every completion handler this object
    // armed holds a copy of it, and cancelling a timer or closing the socket
    // only *posts* each outstanding handler with operation_aborted -- it does
    // not remove it from the io_context's queue.  A handler that runs after
    // this destructor returns (a cancelled timer, a resolve or connect that
    // completed, a read on the closed socket, or a write callback still held by
    // a connection's WriteQueue) would otherwise dereference this freed
    // object; with the token cleared it returns without touching anything.
    //
    // The body is guarded because a destructor must not let anything escape:
    // this one may run while an assertion unwinds a test, and an exception here
    // would call std::terminate instead of reporting the original failure.
    try {
        lifetime_->alive = false;
        cancel_timer(timer_);
        cancel_timer(close_timer_);
        cancel_timer(reclaim_timer_);
        if (stream_)
            stream_->close();
    } catch (...) {
    }
}

void
IrcClient::start()
{
    if (started_)
        return;
    started_ = true;
    stopping_ = false;
    Log::info() << "irc: starting client for " << config_.server << ":" << config_.port
                << " as " << config_.nick << " (tls " << irc_tls_mode_to_string(config_.tls)
                << ")";
    reset_backoff();
    kick_rejoin_backoff_ = config_.kick_rejoin_delay;
    do_resolve();
}

void
IrcClient::stop()
{
    if (stopping_)
        return;
    stopping_ = true;
    started_ = false;
    cancel_timer(timer_);
    cancel_timer(close_timer_);
    cancel_timer(reclaim_timer_);
    close_stream();
    Log::info() << "irc: stopped";
}

void
IrcClient::quit(const std::string& reason)
{
    if (stopping_)
        return;
    stopping_ = true;
    started_ = false;
    cancel_timer(timer_);
    if (state_ != State::disconnected && stream_ && stream_->is_open()) {
        // The reason is spliced into the trailing parameter of QUIT.  A CR, LF
        // or NUL in it would end the line early and let whoever supplied it
        // append commands of their own.  Such a reason is dropped rather than
        // thrown on: the caller asked us to disconnect, and that still happens.
        if (has_line_break(reason)) {
            Log::error() << "irc: refusing QUIT reason with CR, LF or NUL; disconnecting without it";
            queue_line("QUIT");
        } else {
            queue_line(reason.empty() ? "QUIT" : "QUIT :" + reason);
        }
        // Give the queued QUIT a moment to flush before beginning the orderly
        // close.  For TLS that sends close_notify and waits for the peer's;
        // the close timer bounds the wait so a wedged server cannot delay
        // shutdown indefinitely.
        close_timer_.expires_after(std::chrono::milliseconds(250));
        std::shared_ptr<Lifetime> life = lifetime_;
        std::shared_ptr<IrcStream> stream = stream_;
        close_timer_.async_wait(
            [this, life, stream](const boost::system::error_code& ec) {
                if (!life->alive)
                    return;  // the client was destroyed while this timer waited
                if (ec || stream != stream_ || state_ == State::disconnected)
                    return;
                Log::info() << "irc: disconnected after quit";
                close_timer_.expires_after(std::chrono::milliseconds(500));
                std::shared_ptr<Lifetime> life2 = lifetime_;
                close_timer_.async_wait(
                    [this, life2, stream](const boost::system::error_code& ec2) {
                        if (!life2->alive)
                            return;
                        if (ec2 || stream != stream_)
                            return;
                        close_stream();
                    });
                stream_->async_shutdown([this, life, stream]() {
                    if (!life->alive)
                        return;
                    if (stream != stream_ || state_ == State::disconnected)
                        return;
                    close_stream();
                });
            });
    } else {
        Log::info() << "irc: quit requested (not connected)";
    }
}

bool
IrcClient::connected() const
{
    return state_ == State::connected && stream_ && stream_->is_open();
}

const std::string&
IrcClient::nick() const
{
    return current_nick_;
}

void
IrcClient::set_nicklist_callback(NicklistCallback callback)
{
    nicklist_callback_ = std::move(callback);
}

void
IrcClient::set_user_join_callback(UserJoinCallback callback)
{
    user_join_callback_ = std::move(callback);
}

void
IrcClient::send_raw(const std::string& line)
{
    if (has_line_break(line))
        throw std::invalid_argument("IrcClient::send_raw: line must not contain NUL, CR or LF");
    queue_line(line);
}

void
IrcClient::send_privmsg(const std::string& target, const std::string& text)
{
    send_raw("PRIVMSG " + target + " :" + text);
}

void
IrcClient::send_notice(const std::string& target, const std::string& text)
{
    send_raw("NOTICE " + target + " :" + text);
}

void
IrcClient::send_action(const std::string& target, const std::string& text)
{
    // The text is framed as CTCP, so a SOH in it would end the frame early
    // inside the line; the line-break check in send_raw() covers the rest.
    if (text.find('\001') != std::string::npos)
        throw std::invalid_argument("IrcClient::send_action: text must not contain SOH");
    send_raw("PRIVMSG " + target + " :\001ACTION " + text + "\001");
}

void
IrcClient::join_channel(const std::string& channel)
{
    if (!is_channel(channel))
        throw std::invalid_argument("IrcClient::join_channel: channel must start with '#', '&', '+', or '!'");
    send_raw("JOIN " + channel);
}

void
IrcClient::part_channel(const std::string& channel, const std::string& reason)
{
    // The reason is a trailing parameter, so spaces in it are legal; a CR, LF
    // or NUL would break out of the line and is rejected.
    if (has_line_break(reason))
        throw std::invalid_argument("IrcClient::part_channel: reason must not contain NUL, CR or LF");
    send_raw(reason.empty() ? "PART " + channel : "PART " + channel + " :" + reason);
}

void
IrcClient::set_user_mode(const std::string& modes)
{
    if (modes.empty())
        return;
    send_raw("MODE " + current_nick_ + " " + modes);
    user_modes_ = modes;
}

void
IrcClient::do_resolve()
{
    if (stopping_)
        return;
    state_ = State::connecting;
    // A fresh stream for this attempt.  A frame queued for a connection that
    // has gone is never written to the next one: the previous stream is
    // released here, and its queue holds its frames (and the stream each was
    // written to) until the last write to them completes.  See WriteQueue.
    try {
        stream_ = make_irc_stream(io_, make_stream_config());
    } catch (const std::exception& e) {
        Log::error() << "irc: cannot build stream for " << config_.server << ":"
                     << config_.port << ": " << e.what();
        handle_disconnect();
        return;
    }
    // Capture this attempt's stream so a resolve that a later attempt has
    // superseded is ignored rather than connecting the wrong stream.
    std::shared_ptr<IrcStream> stream = stream_;
    std::shared_ptr<Lifetime> life = lifetime_;
    // Resolve the host to every address (IPv4 and IPv6); async_connect() then
    // tries them in order until one succeeds.
    resolver_.async_resolve(config_.server, std::to_string(config_.port),
        [this, life, stream](const boost::system::error_code& ec,
                             boost::asio::ip::tcp::resolver::results_type endpoints) {
            if (!life->alive)
                return;  // the client was destroyed while this resolve ran
            if (stream != stream_)
                return;  // a superseded attempt's resolve; not ours to act on
            if (ec) {
                Log::error() << "irc: resolve " << config_.server << " failed: " << ec.message();
                handle_disconnect();
                return;
            }
            do_connect(endpoints);
        });
}

void
IrcClient::do_connect(const boost::asio::ip::tcp::resolver::results_type& endpoints)
{
    if (!stream_)
        return;
    std::shared_ptr<IrcStream> stream = stream_;
    std::shared_ptr<Lifetime> life = lifetime_;
    stream->async_connect(endpoints,
        [this, life, stream](const boost::system::error_code& ec) {
            if (!life->alive)
                return;  // the client was destroyed while this connect ran
            if (stream != stream_)
                return;  // a superseded attempt's connect; not ours to act on
            if (ec) {
                Log::error() << "irc: connect to " << config_.server << ":" << config_.port
                             << " failed: " << ec.message();
                handle_disconnect();
                return;
            }
            Log::info() << "irc: connected to " << config_.server << ":" << config_.port
                        << " (" << stream->peer_address() << ")";
            const std::string detail = stream->description();
            if (!detail.empty())
                Log::info() << "irc: tls: " << detail;
            state_ = State::registering;
            alternate_attempt_ = 0;
            displaced_ = false;
            cancel_timer(reclaim_timer_);
            current_nick_ = original_nick_;
            send_nick_and_user();
            do_read();
        });
}

void
IrcClient::send_nick_and_user()
{
    queue_line("NICK " + current_nick_);
    queue_line("USER " + config_.username + " 0 * :" + config_.realname);
}

void
IrcClient::do_read()
{
    if (!stream_)
        return;
    // Capture this attempt's stream: a read left over from a previous
    // connection completes against a stream this attempt no longer owns, and
    // must not be allowed to drive this connection's state or touch the read
    // buffer.  Holding the shared pointer also keeps the stream alive for the
    // read in flight.
    std::shared_ptr<IrcStream> stream = stream_;
    std::shared_ptr<Lifetime> life = lifetime_;
    stream->async_read_some(boost::asio::buffer(read_chunk_),
        [this, life, stream](const boost::system::error_code& ec, std::size_t n) {
            if (!life->alive)
                return;  // the client was destroyed while this read was in flight
            if (stream != stream_)
                return;  // a superseded connection's read; not ours to act on
            if (ec) {
                if (ec == boost::asio::error::eof || ec == boost::asio::error::connection_reset)
                    Log::info() << "irc: connection to " << config_.server << " closed";
                else
                    Log::error() << "irc: read from " << config_.server << " failed: " << ec.message();
                handle_disconnect();
                return;
            }
            line_buffer_.append(read_chunk_.data(), n);
            if (line_buffer_.size() > kMaxBufferedBytes) {
                Log::error() << "irc: read buffer exceeded " << kMaxBufferedBytes
                             << " bytes without a newline; treating the server as broken";
                handle_disconnect();
                return;
            }
            process_lines();
            do_read();
        });
}

void
IrcClient::process_lines()
{
    std::size_t pos;
    while ((pos = line_buffer_.find('\n')) != std::string::npos) {
        std::string line = line_buffer_.substr(0, pos);
        line_buffer_.erase(0, pos + 1);
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.empty())
            continue;
        if (line.size() > kMaxLineLength) {
            Log::warn() << "irc: line exceeds " << kMaxLineLength << " octets; "
                        << "handling the truncated prefix";
            line.resize(kMaxLineLength);
        }
        // A line is one protocol message: its framing CRLF was consumed above.
        // A CR still inside means the sender embedded one in a parameter, which
        // no legitimate message does, and which this client must never carry
        // on into an outbound line.  The message is malformed, so it is dropped
        // whole rather than repaired: every handler downstream then sees
        // CR-free text by construction.
        if (line.find('\r') != std::string::npos) {
            Log::warn() << "irc: dropping inbound line with an embedded CR";
            continue;
        }
        handle_line(line);
    }
}

void
IrcClient::handle_line(const std::string& line)
{
    Log::debug() << "irc: received: " << log_safe(line);
    // NUL is not legal anywhere in an IRC message and would act as a string
    // terminator in anything that later treats the value as a C string.  The
    // framer has already stripped CR; a line that still carries a control
    // character this client would splice into an outbound line is refused
    // whole rather than parsed.
    if (has_line_break(line)) {
        Log::warn() << "irc: ignoring inbound line carrying NUL or CR";
        return;
    }
    const IrcMessage msg = parse_message(line);
    const std::string& cmd = msg.command;
    if (cmd == "PING") {
        handle_ping(msg.params);
    } else if (cmd == "PONG") {
        Log::debug() << "irc: pong from "
                     << (msg.prefix.empty() ? std::string("server") : log_safe(msg.prefix));
    } else if (cmd == "JOIN") {
        handle_join(msg.prefix, msg.params);
    } else if (cmd == "KICK") {
        handle_kick(msg.prefix, msg.params);
    } else if (cmd == "PRIVMSG") {
        handle_privmsg(msg.prefix, msg.params);
    } else if (cmd == "NOTICE") {
        handle_notice(msg.prefix, msg.params);
    } else if (cmd == "MODE") {
        handle_mode(msg.prefix, msg.params);
    } else if (cmd == "NICK") {
        handle_nick(msg.prefix, msg.params);
    } else if (cmd == "QUIT") {
        handle_quit(msg.prefix, msg.params);
    } else if (cmd == "ERROR") {
        const std::string reason = param(msg.params, 0);
        Log::error() << "irc: server ERROR: " << log_safe(reason);
        handle_disconnect();
    } else if (cmd.size() == 3 && cmd[0] >= '0' && cmd[0] <= '9' &&
               cmd[1] >= '0' && cmd[1] <= '9' && cmd[2] >= '0' && cmd[2] <= '9') {
        handle_numeric(msg.params, (cmd[0] - '0') * 100 + (cmd[1] - '0') * 10 + (cmd[2] - '0'));
    } else {
        Log::debug() << "irc: unhandled command " << log_safe(cmd);
    }
}

void
IrcClient::handle_numeric(const std::vector<std::string>& params, int code)
{
    switch (code) {
    case 5: // RPL_ISUPPORT
        handle_isupport(params);
        break;
    case 1: { // RPL_WELCOME: <client> :Welcome to the Internet Relay Network <nick>...
        // The registered nick is whatever the server put in the first
        // parameter, and this client splices current_nick_ into NICK, MODE and
        // (on reclaim) further commands.  A nick that would inject a parameter
        // or a line break is not adopted: registration is treated as failed
        // and the connection is dropped, which is also what a malformed 001
        // means.  An absent parameter is the same case.
        if (!is_valid_nick(param(params, 0))) {
            Log::error() << "irc: server sent a malformed welcome nick; disconnecting";
            handle_disconnect();
            return;
        }
        current_nick_ = params[0];
        // original_nick_ stays the configured preferred nick.  When the server
        // assigned us a fallback (preferred nick in use, typically our own
        // previous connection's ghost still holding it), mark ourselves
        // displaced and start trying to reclaim the preferred nick.
        if (state_ != State::connected) {
            state_ = State::connected;
            Log::info() << "irc: registered as " << current_nick_ << " on " << config_.server;
            reset_backoff();
            kick_rejoin_backoff_ = config_.kick_rejoin_delay;
            if (current_nick_ != original_nick_) {
                displaced_ = true;
                Log::info() << "irc: preferred nick " << original_nick_ << " is in use; "
                            << "using " << current_nick_ << " and will reclaim the preferred "
                            << "nick when it becomes free";
                schedule_nick_reclaim();
            } else {
                displaced_ = false;
                cancel_timer(reclaim_timer_);
            }
            if (!config_.user_modes.empty())
                queue_line("MODE " + current_nick_ + " " + config_.user_modes);
            if (!config_.channel.empty())
                queue_line("JOIN " + config_.channel);
        }
        break;
    }
    case 353: { // RPL_NAMREPLY: <client> <symbol> <channel> :<names>
        const std::string channel = param(params, 2);
        // The channel is server-controlled and becomes both this map's key and
        // a command target; one that is not a channel name (and so would inject
        // a parameter) is refused.
        if (!is_channel(channel) || has_line_break(channel)) {
            Log::warn() << "irc: ignoring NAMES list for a malformed channel";
            break;
        }
        const std::vector<std::string> nicks = parse_nick_list(param(params, 3));
        // The map is keyed by a server-supplied name, so both axes need a
        // bound: a fresh entry is only made while the map is under its limit,
        // and each entry's list stops at kMaxNicklistSize.
        auto entry = nicklists_.find(channel);
        if (entry == nicklists_.end()) {
            if (nicklists_.size() >= kMaxNicklistChannels) {
                Log::warn() << "irc: nick lists for " << kMaxNicklistChannels
                            << " channels already tracked; ignoring names for "
                            << log_safe(channel);
                break;
            }
            entry = nicklists_.emplace(channel, std::vector<std::string>()).first;
        }
        std::vector<std::string>& acc = entry->second;
        if (acc.size() < kMaxNicklistSize) {
            const std::size_t keep = std::min(nicks.size(), kMaxNicklistSize - acc.size());
            acc.insert(acc.end(), nicks.begin(), nicks.begin() + static_cast<std::ptrdiff_t>(keep));
            if (keep < nicks.size())
                Log::warn() << "irc: nick list for " << log_safe(channel) << " capped at "
                            << kMaxNicklistSize;
        } else {
            Log::warn() << "irc: nick list for " << log_safe(channel) << " already at the "
                        << kMaxNicklistSize << "-nick cap; ignoring further names";
        }
        Log::debug() << "irc: " << log_safe(channel) << ": " << nicks.size() << " names";
        break;
    }
    case 366: { // RPL_ENDOFNAMES: <client> <channel> :End of /NAMES list.
        const std::string channel = param(params, 1);
        // find(), not [], so an end-of-names for a channel never listed leaves
        // the map alone instead of creating an empty entry for it.
        const auto it = nicklists_.find(channel);
        if (it != nicklists_.end()) {
            Log::info() << "irc: end of names for " << log_safe(channel) << " ("
                        << it->second.size() << " nicks)";
            // The callback is the owner's code (the node caches the nicks it
            // names) and it runs inside this client's read handler, so what it
            // throws is caught here rather than allowed to unwind the event
            // loop.  The nicklist is consumed either way.
            if (nicklist_callback_) {
                try {
                    nicklist_callback_(channel, it->second);
                } catch (const std::exception& e) {
                    Log::error() << "irc: the nicklist callback threw: "
                                 << e.what();
                }
            }
            nicklists_.erase(it);
        }
        break;
    }
    case 433: // ERR_NICKNAMEINUSE
        if (state_ == State::registering) {
            try_alternate_nick();
        } else if (displaced_ && param(params, 1) == original_nick_) {
            // A periodic reclaim attempt was refused; the holder is still
            // around.  The reclaim timer will try again.
            Log::debug() << "irc: preferred nick " << original_nick_
                         << " still in use; will retry";
        } else {
            Log::warn() << "irc: nick " << log_safe(param(params, 1)) << " is in use";
        }
        break;
    case 471:   // ERR_CHANNELISFULL
    case 473:   // ERR_INVITEONLYCHAN
    case 474: { // ERR_BANNEDFROMCHAN
        const std::string channel = param(params, 1);
        Log::warn() << "irc: cannot join " << log_safe(channel) << " (numeric " << code
                    << "); retrying";
        if (!channel.empty())
            schedule_rejoin(channel);
        break;
    }
    case 372:   // RPL_MOTD
    case 375:   // RPL_MOTDSTART
    case 376:   // RPL_ENDOFMOTD
    case 422:   // ERR_NOMOTD
        Log::debug() << "irc: motd (numeric " << code << ")";
        break;
    default:
        Log::debug() << "irc: numeric " << code;
        break;
    }
}

void
IrcClient::handle_isupport(const std::vector<std::string>& params)
{
    // RPL_ISUPPORT: <client> <token>... [<token>...] :are supported by this
    // server.  The first param is our own nick; the tokens may span several
    // 005 lines and, on some servers, spill into the trailing param, where
    // several tokens are joined with spaces.
    for (std::size_t i = 1; i < params.size(); ++i) {
        const std::string& token = params[i];
        const std::size_t eq = token.find("NICKLEN=");
        if (eq == std::string::npos)
            continue;
        // The value runs to the end of the token, or to the next space when
        // the trailing param carries several space-joined tokens.
        const std::size_t end = token.find(' ', eq + 8);
        const std::string value = token.substr(eq + 8, end == std::string::npos
                                                          ? std::string::npos
                                                          : end - (eq + 8));

        unsigned long nicklen = 0;
        bool valid = !value.empty();
        for (const char c : value) {
            if (c < '0' || c > '9') {
                valid = false;
                break;
            }
            nicklen = nicklen * 10 + static_cast<unsigned long>(c - '0');
            if (nicklen > 512) { // sanity bound; real servers advertise far less
                valid = false;
                break;
            }
        }
        if (!valid) {
            Log::debug() << "irc: malformed NICKLEN token '" << token << "'";
            continue;
        }
        Log::debug() << "irc: server NICKLEN is " << nicklen;
        if (current_nick_.size() > nicklen) {
            Log::warn() << "irc: nick '" << current_nick_ << "' is "
                        << current_nick_.size()
                        << " characters but the server limits nicks to " << nicklen;
        }
    }
}

void
IrcClient::handle_ping(const std::vector<std::string>& params)
{
    const std::string token = param(params, 0);
    // The token is echoed back verbatim in the trailing parameter of PONG.  A
    // CR, LF or NUL in it would end the PONG line early and turn the remainder
    // into a command of the sender's choosing, so such a PING is not answered
    // (a server that needs the PONG will drop a connection whose PING it broke
    // with its own bytes).  An empty token still gets the bare PONG the RFC
    // asks for.
    if (has_line_break(token)) {
        Log::warn() << "irc: ignoring PING whose token carries CR, LF or NUL";
        return;
    }
    Log::debug() << "irc: ping from server";
    queue_line(token.empty() ? "PONG" : "PONG :" + token);
}

void
IrcClient::handle_join(const std::string& prefix, const std::vector<std::string>& params)
{
    const std::string channel = param(params, 0);
    const std::string nick = prefix.empty() ? std::string() : nick_from_prefix(prefix);
    // Both fields are remote input, and the nick is handed to the application's
    // join callback (in the node it is decoded as a peer identity).  A JOIN
    // whose nick or channel is not well formed is ignored rather than acted on.
    if (!is_valid_nick(nick) || !is_channel(channel) || has_line_break(channel)) {
        Log::debug() << "irc: ignoring malformed JOIN";
        return;
    }
    if (nick == current_nick_) {
        Log::info() << "irc: joined " << log_safe(channel);
        kick_rejoin_backoff_ = config_.kick_rejoin_delay;
    } else {
        Log::info() << "irc: " << log_safe(nick) << " joined " << log_safe(channel);
        // Owner code, in this client's read handler: see the nicklist callback
        // above.
        if (user_join_callback_) {
            try {
                user_join_callback_(channel, nick);
            } catch (const std::exception& e) {
                Log::error() << "irc: the user-join callback threw: "
                             << e.what();
            }
        }
    }
}

void
IrcClient::handle_kick(const std::string& prefix, const std::vector<std::string>& params)
{
    // KICK <channel> <user> [:<comment>]
    if (params.size() < 2)
        return;
    const std::string& channel = params[0];
    const std::string& kicked = params[1];
    if (kicked == current_nick_) {
        Log::warn() << "irc: kicked from " << log_safe(channel) << " by "
                    << log_safe(prefix.empty() ? std::string("server")
                                               : nick_from_prefix(prefix));
        schedule_rejoin(channel);
    } else {
        Log::debug() << "irc: " << log_safe(kicked) << " kicked from " << log_safe(channel);
    }
}

void
IrcClient::handle_privmsg(const std::string& prefix, const std::vector<std::string>& params)
{
    // PRIVMSG <target> :<text>
    if (params.size() < 2)
        return;
    const std::string& target = params[0];
    const std::string& text = params[1];
    const std::string sender = prefix.empty() ? std::string() : nick_from_prefix(prefix);
    if (is_channel(target)) {
        Log::debug() << "irc: [" << log_safe(target) << "] <" << log_safe(sender) << "> "
                     << log_safe(text);
        handle_ctcp(sender, target, text, true);
    } else {
        Log::info() << "irc: [" << log_safe(target) << "] <" << log_safe(sender) << "> "
                    << log_safe(text);
        handle_ctcp(sender, target, text, false);
    }
}

void
IrcClient::handle_notice(const std::string& prefix, const std::vector<std::string>& params)
{
    // NOTICE <target> :<text>.  CTCP replies (which must not be answered, to
    // avoid reply loops) also arrive here; both are logged and ignored.
    if (params.size() < 2)
        return;
    const std::string& target = params[0];
    const std::string sender = prefix.empty() ? std::string() : nick_from_prefix(prefix);
    if (is_channel(target))
        Log::debug() << "irc: notice to " << log_safe(target) << " from " << log_safe(sender);
    else
        Log::info() << "irc: notice from " << log_safe(sender);
}

void
IrcClient::handle_mode(const std::string& /*prefix*/, const std::vector<std::string>& params)
{
    // MODE <target> [<modes> [<args>...]].  User mode changes on our own nick
    // are tracked; channel modes are logged and ignored.
    const std::string target = param(params, 0);
    if (target.empty())
        return;
    if (target == current_nick_) {
        user_modes_ = param(params, 1);
        Log::debug() << "irc: user mode is now " << log_safe(user_modes_);
    } else {
        Log::debug() << "irc: mode change on " << log_safe(target);
    }
}

void
IrcClient::handle_nick(const std::string& prefix, const std::vector<std::string>& params)
{
    const std::string new_nick = param(params, 0);
    const std::string old_nick = prefix.empty() ? current_nick_ : nick_from_prefix(prefix);
    if (old_nick == current_nick_) {
        // Our own nick change, as the server reports it.  The new value is
        // remote input that this client would go on to splice into outbound
        // commands, so a malformed one is refused and the nick we hold is
        // left as it was; the server and the client then disagree, which the
        // next 433 or welcome resolves.
        if (!is_valid_nick(new_nick)) {
            Log::warn() << "irc: ignoring NICK change to a malformed nick";
            return;
        }
        Log::info() << "irc: nick changed from " << log_safe(old_nick) << " to "
                    << log_safe(new_nick);
        current_nick_ = new_nick;
        if (current_nick_ == original_nick_ && displaced_) {
            // A reclaim attempt succeeded; back on the preferred nick.
            Log::info() << "irc: reclaimed preferred nick " << original_nick_;
            displaced_ = false;
            cancel_timer(reclaim_timer_);
        }
    } else {
        if (new_nick.empty())
            return;
        Log::debug() << "irc: " << log_safe(old_nick) << " is now " << log_safe(new_nick);
        // The holder of the preferred nick renamed away (often our own ghost
        // changing nick before the connection finally closes): the nick is
        // free again, so try to reclaim it now.
        if (displaced_ && old_nick == original_nick_)
            attempt_nick_reclaim();
    }
}

void
IrcClient::handle_quit(const std::string& prefix, const std::vector<std::string>& params)
{
    // QUIT [:<message>].  When the nick we are displaced from leaves (typically
    // the server finally dropping our own timed-out ghost connection), its nick
    // becomes free: try to reclaim it right away.  The reclaim timer continues
    // to poll as a backstop for the case where no QUIT is ever seen.
    const std::string nick = prefix.empty() ? std::string() : nick_from_prefix(prefix);
    if (nick.empty())
        return;
    Log::debug() << "irc: " << log_safe(nick) << " quit: " << log_safe(param(params, 0));
    if (displaced_ && nick == original_nick_)
        attempt_nick_reclaim();
}

void
IrcClient::handle_ctcp(const std::string& sender, const std::string& target,
                       const std::string& text, bool to_channel)
{
    // A CTCP message is framed with SOH (0x01) at both ends.  Requests arrive
    // via PRIVMSG; VERSION and PING are answered with a NOTICE, everything else
    // is logged at the level matching where it arrived and ignored.
    if (text.size() < 2 || text.front() != '\x01' || text.back() != '\x01')
        return;
    const std::string body = text.substr(1, text.size() - 2);
    const std::size_t sp = body.find(' ');
    const std::string verb = sp == std::string::npos ? body : body.substr(0, sp);
    const std::string arg = sp == std::string::npos ? std::string() : body.substr(sp + 1);
    if (verb == "ACTION") {
        if (to_channel)
            Log::debug() << "irc: action by " << log_safe(sender) << " in " << log_safe(target);
        else
            Log::info() << "irc: action from " << log_safe(sender);
    } else if (verb == "VERSION") {
        Log::info() << "irc: CTCP VERSION request from " << log_safe(sender);
        if (ctcp_reply_target_ok(sender))
            queue_line("NOTICE " + sender + " :\001VERSION " + config_.version_string + "\001");
    } else if (verb == "PING") {
        Log::info() << "irc: CTCP PING request from " << log_safe(sender);
        // The argument is echoed back verbatim, so it is the one field here
        // that comes straight from the sender.  A CR/LF/NUL would break out of
        // the reply line, and a SOH would end the CTCP frame early within that
        // line; any of them means this request is not answered.
        if (ctcp_reply_target_ok(sender) && !has_line_break(arg) &&
            arg.find('\001') == std::string::npos)
            queue_line("NOTICE " + sender + " :\001PING " + arg + "\001");
        else
            Log::warn() << "irc: refusing CTCP PING reply to " << log_safe(sender)
                        << ": request carries CR, LF, NUL or SOH";
    } else {
        Log::info() << "irc: CTCP " << log_safe(verb) << " from " << log_safe(sender);
    }
}

void
IrcClient::try_alternate_nick()
{
    if (alternate_attempt_ >= config_.max_alternate_nicks) {
        Log::error() << "irc: nick " << original_nick_ << " in use; giving up on "
                     << config_.server;
        handle_disconnect();
        return;
    }
    ++alternate_attempt_;
    current_nick_ = original_nick_ + std::string(alternate_attempt_, '_');
    Log::warn() << "irc: nick in use; trying " << log_safe(current_nick_);
    queue_line("NICK " + current_nick_);
}

void
IrcClient::attempt_nick_reclaim()
{
    if (stopping_ || state_ != State::connected || !stream_ || !stream_->is_open() || !displaced_)
        return;
    Log::info() << "irc: attempting to reclaim preferred nick " << original_nick_;
    queue_line("NICK " + original_nick_);
    schedule_nick_reclaim();
}

void
IrcClient::schedule_nick_reclaim()
{
    reclaim_timer_.expires_after(config_.nick_reclaim_delay);
    std::shared_ptr<Lifetime> life = lifetime_;
    reclaim_timer_.async_wait([this, life](const boost::system::error_code& ec) {
        if (!life->alive)
            return;  // the client was destroyed while this timer waited
        if (ec || stopping_ || !displaced_ || state_ != State::connected)
            return;
        attempt_nick_reclaim();
    });
}

void
IrcClient::queue_line(const std::string& line)
{
    if (state_ != State::registering && state_ != State::connected)
        return;
    if (!stream_)
        return;
    // Every outbound line goes through here, so the CR/LF invariant is
    // enforced once, at the single choke point: no caller -- including the
    // handlers that build replies out of remote input -- can splice a second
    // protocol line into the one it is sending.  The public send_raw() rejects
    // such a line outright; the internal callers have already sanitized theirs,
    // and a frame that still carries a break is dropped rather than written.
    if (has_line_break(line)) {
        Log::error() << "irc: dropping outbound line carrying CR, LF or NUL";
        return;
    }
    std::string out = line;
    if (out.size() > kMaxSendLength) {
        Log::warn() << "irc: truncating outbound line (" << out.size() << " octets) to "
                    << kMaxSendLength;
        out.resize(kMaxSendLength);
    }
    out += "\r\n";
    // Hand the frame to the queue rather than writing it here.  The queue holds
    // the frame's storage until its write completes, so the async_write never
    // refers to a buffer that has been freed, and it writes one frame at a time
    // so a second write is never armed on a socket that already has one.  A
    // frame whose socket has gone is dropped, with this callback invoked,
    // rather than buffered for the next connection.  See WriteQueue.
    std::shared_ptr<Lifetime> life = lifetime_;
    stream_->send(std::move(out),
        [this, life](const boost::system::error_code& ec, std::size_t /*n*/) {
            // The queue holds this callback until the frame is written or
            // dropped, and it outlives this client whenever a write is in
            // flight (the async_write completion holds the queue), so this can
            // run after the client has been destroyed.  It must not read or
            // write the client's state then.
            if (!life->alive)
                return;
            // operation_aborted means a deliberate close discarded the frame --
            // stop(), quit(), or a reconnect -- and no_buffer_space means the
            // frame was dropped at the queue bound.  Neither says the socket is
            // unusable.  Any other error does; the state guard keeps the first
            // such callback the only one that acts, so a connection that fails
            // with several frames queued reports the failure once.
            if (ec && ec != boost::asio::error::operation_aborted &&
                ec != boost::asio::error::no_buffer_space &&
                state_ != State::disconnected) {
                Log::warn() << "irc: write failed: " << ec.message();
                handle_disconnect();
            }
        });
}

void
IrcClient::handle_disconnect()
{
    if (state_ == State::disconnected)
        return;
    state_ = State::disconnected;
    close_stream();
    if (stopping_)
        return;
    Log::info() << "irc: disconnected from " << config_.server << "; reconnecting";
    schedule_reconnect();
}

void
IrcClient::schedule_reconnect()
{
    cancel_timer(timer_);
    timer_.expires_after(current_backoff_);
    std::shared_ptr<Lifetime> life = lifetime_;
    timer_.async_wait([this, life](const boost::system::error_code& ec) {
        if (!life->alive)
            return;  // the client was destroyed while this timer waited
        if (ec || stopping_)
            return;
        Log::info() << "irc: reconnecting to " << config_.server << ":" << config_.port;
        do_resolve();
    });
    // Grow the delay for the attempt after this one; reset on registration.
    current_backoff_ = std::min(current_backoff_ * 2, config_.reconnect_max_delay);
}

void
IrcClient::schedule_rejoin(const std::string& channel)
{
    // The channel comes from a KICK or an ERR_*CHAN numeric and is spliced into
    // the JOIN queued below, so it must be a channel target and free of line
    // breaks; anything else is refused rather than queued.
    if (!is_channel(channel) || has_line_break(channel)) {
        Log::warn() << "irc: not rejoining a malformed channel name";
        return;
    }
    cancel_timer(timer_);
    timer_.expires_after(kick_rejoin_backoff_);
    std::shared_ptr<Lifetime> life = lifetime_;
    timer_.async_wait([this, life, channel](const boost::system::error_code& ec) {
        if (!life->alive)
            return;  // the client was destroyed while this timer waited
        if (ec || stopping_)
            return;
        if (state_ != State::connected)
            return;
        Log::info() << "irc: rejoining " << log_safe(channel);
        queue_line("JOIN " + channel);
        kick_rejoin_backoff_ = std::min(kick_rejoin_backoff_ * 2, config_.reconnect_max_delay);
    });
}

void
IrcClient::reset_backoff()
{
    current_backoff_ = config_.reconnect_delay;
}

void
IrcClient::cancel_timer(boost::asio::steady_timer& timer) noexcept
{
    // The build defines BOOST_ASIO_NO_DEPRECATED, which removes the
    // non-throwing cancel(error_code&) overload, so the throwing one is used
    // and any failure is swallowed: cleanup has no caller to report to.
    try {
        timer.cancel();
    } catch (...) {
    }
}

IrcStreamConfig
IrcClient::make_stream_config() const
{
    IrcStreamConfig stream_config;
    stream_config.host = config_.server;
    stream_config.port = config_.port;
    stream_config.tls = config_.tls;
    stream_config.tls_handshake_timeout = config_.tls_handshake_timeout;
    stream_config.connect_deadline = config_.connect_deadline;
    return stream_config;
}

void
IrcClient::close_stream()
{
    // Closing the stream aborts the write in flight.  Its completion handler
    // runs with operation_aborted and only then releases the frame the queue
    // still holds, so the queue never refers to storage that has been freed and
    // never pops a frame it did not write.  The frames still queued behind it
    // are discarded here, so their callbacks run now rather than when a later
    // connection's stream is written to.  See WriteQueue.
    if (stream_) {
        stream_->clear_writes();
        stream_->close();
    }
    state_ = State::disconnected;
    displaced_ = false;
    cancel_timer(reclaim_timer_);
    cancel_timer(close_timer_);
    line_buffer_.clear();
}

} // namespace dqvn
