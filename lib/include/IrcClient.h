// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_IRCCLIENT_H
#define DQVN_IRCCLIENT_H

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>

#include <IrcStream.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace dqvn
{
    // An IRC client, RFC 2812 compliant, for talking to IRC servers from
    // within the dqvn library.  This is the building block the project uses
    // for its IRC-based pieces (the node-discovery channel); it is a client
    // only, never a server.
    //
    // Security: the connection may be plain TCP (`off`) or TLS with no
    // certificate validation (`noauth`); see IrcStream and docs/irc-tls.md.
    // A TLS failure is never downgraded to plaintext, and every network
    // operation remains asynchronous.
    //
    // Every IrcClient instance owns its entire connection state: socket, read
    // and write buffers, timers, current nick, callbacks, and reconnect
    // bookkeeping.  There is no shared or static state, so any number of
    // instances may run at once, each with its own server, nick, and channel
    // (they may share one io_context or each drive its own thread).
    //
    // The class is driven by Boost.Asio on the io_context passed to the
    // constructor: the caller must run that context (io_context::run or a
    // variant) for any I/O to happen.  Like all Asio objects, an instance is
    // not thread-safe: call its methods only from a thread running the
    // context, or a thread that has exclusive access while the context is
    // stopped.
    //
    // Security: all protocol parsing and framing operates on std::string and
    // std::array buffers with explicit length checks; there is no C-string
    // handling, no printf-style formatting of remote data, and no unbounded
    // buffering (see the read-loop guards in the implementation).  Inputs are
    // validated at construction, and outbound lines are clamped to the RFC
    // 2812 512-octet limit.
    //
    // Remote input is treated as hostile throughout.  Every outbound line is
    // checked at the single point it is queued, so nothing received -- a CTCP
    // request, a nickname, a channel name, a PING token -- can inject a CR, LF
    // or NUL and append commands of its own to a line this client sends; the
    // values that would are refused where they enter (see the CR/LF/NUL
    // checks in the implementation) rather than escaped.  A server-assigned
    // nick that is not a plausible nickname is refused instead of adopted, so
    // the server cannot steer the commands this client later sends, and the
    // number of tracked channels and the length of each tracked NAMES list are
    // both capped.  Text that reaches a log record is rendered with every
    // non-printable byte replaced, so remote data cannot forge or split log
    // entries or drive terminal escapes in a console sink.
    //
    // Lifecycle: call start() to begin the connect/register/reconnect cycle
    // and stop() or quit() to end it.  As with any Asio object, call stop() or
    // quit() first and stop the io_context before destroying an instance.
    //
    // Destroying an instance whose io_context still holds queued handlers for
    // it is nonetheless safe: every completion handler this class arms holds a
    // shared lifetime token (see lifetime_), and the destructor clears that
    // token, so a handler that runs afterwards returns without touching any of
    // the client's state.  This matters because cancel() does not remove a
    // handler -- it completes it with operation_aborted, which *posts* it to
    // run later -- and because a frame queued for a connection with a write in
    // flight is held by that connection's WriteQueue, which outlives this
    // object.  This covers handlers that are queued behind the destructor, not
    // ones already running: destroying an instance while another thread
    // executes one of its handlers is still a data race, as for any Asio
    // object.
    class IrcClient
    {
    public:
        // Connection and behavior configuration.  Validated in the
        // constructor: `server` and `nick` must be nonempty, `channel`, when
        // set, must start with '#', '&', '+', or '!', `port` must be nonzero,
        // and the identity/channel strings must contain no spaces, NUL or
        // CR/LF (they are spliced into IRC commands verbatim, so this prevents
        // protocol injection).  `realname` is the exception: it is the trailing
        // parameter of USER, so spaces are allowed (only NUL and CR/LF are
        // rejected).  `user_modes` and `version_string` are spliced into the
        // MODE command and the CTCP VERSION reply, so they too may carry
        // neither NUL nor CR/LF; spaces in the version string are legal, as it
        // is a trailing parameter.
        struct Config
        {
            std::string server;                       // hostname or IP address
            uint16_t port = 6667;                     // default IRC server port
            std::string nick;                         // preferred (registration) nick
            std::string username;                     // USER command; defaults to nick
            std::string realname;                     // USER realname; defaults to nick
            std::string channel;                      // auto-join on connect; empty = none
            std::string user_modes;                   // e.g. "+i", sent after registration
            std::string version_string;               // CTCP VERSION reply; defaults to the library version
            // Transport security for the IRC connection.  Only `off` and
            // `noauth` are supported; `off` is the default so an existing
            // configuration keeps its plain-TCP behaviour.
            IrcTlsMode tls = IrcTlsMode::off;
            // Bounds on one attempt: one TLS handshake, and the whole
            // resolved endpoint list.
            std::chrono::milliseconds tls_handshake_timeout = std::chrono::milliseconds(15000);
            std::chrono::milliseconds connect_deadline = std::chrono::milliseconds(30000);
            std::chrono::milliseconds reconnect_delay = std::chrono::milliseconds(2000);
            std::chrono::milliseconds reconnect_max_delay = std::chrono::milliseconds(60000);
            std::chrono::milliseconds kick_rejoin_delay = std::chrono::milliseconds(3000);
            std::chrono::milliseconds nick_reclaim_delay = std::chrono::milliseconds(30000);
            unsigned int max_alternate_nicks = 3;     // 433 retries before giving up
        };
        // When the preferred nick is in use (for example, our own previous
        // connection's ghost still holds it after the server drops us) the
        // client registers under a fallback nick and, every nick_reclaim_delay
        // while displaced, tries to reclaim the preferred nick.  A QUIT (or
        // nick change away) from the holder triggers an immediate attempt.

        // Fired once with the full nick list when the channel's NAMES list
        // completes (RPL_ENDOFNAMES).  The nicks have any status prefixes
        // ('@', '+', '%', '&', '~') stripped.
        using NicklistCallback = std::function<void(const std::string& channel,
                                                    const std::vector<std::string>& nicks)>;
        // Fired when another user joins the channel.  Not fired for the
        // client's own JOIN.
        using UserJoinCallback = std::function<void(const std::string& channel,
                                                    const std::string& nick)>;

        // Check `config` against the rules above, throwing std::invalid_argument
        // if it is unusable.  The constructor calls this before registering
        // anything with the io_context, so it can also be used to validate a
        // configuration without creating a client (and without creating that
        // client's timers).
        static void validate_config(const Config& config);

        // Construct a client for `config`, to be driven by `io`.  Throws
        // std::invalid_argument for an invalid configuration (see Config).
        IrcClient(boost::asio::io_context& io, const Config& config);

        // Not copyable: each instance owns sockets and pending operations.
        IrcClient(const IrcClient&) = delete;
        IrcClient& operator=(const IrcClient&) = delete;

        // Cancels timers and closes the socket.  Safe only when the io_context
        // is not concurrently running handlers for this instance.
        ~IrcClient();

        // Begin the connect/register cycle, including periodic reconnects
        // while the server is unreachable.  No-op if already started.
        void start();

        // Close the connection without a QUIT and stop reconnecting.  Safe to
        // call from a handler.
        void stop();

        // Send QUIT, allow the pending writes to flush, then close.  Stops
        // reconnecting.  Safe to call from a handler.  A `reason` carrying NUL,
        // CR or LF would break out of the QUIT line, so it is discarded (with
        // an error logged) and the client still disconnects.
        void quit(const std::string& reason = std::string());

        // True once registered (RPL_WELCOME received) and the socket is open.
        bool connected() const;

        // The nick currently held on the server.  While the preferred nick is
        // in use this is the fallback nick being used (which may later become
        // the preferred nick again once it is reclaimed).  Empty until
        // registration completes.
        const std::string& nick() const;

        // Register the callback invoked with the channel's nick list when the
        // NAMES list completes, and the callback invoked when another user
        // joins the configured channel.  May be called at any time; an
        // existing callback is replaced.
        void set_nicklist_callback(NicklistCallback callback);
        void set_user_join_callback(UserJoinCallback callback);

        // Outbound messages.  send_raw() takes a complete IRC line without a
        // trailing CRLF and throws std::invalid_argument if the line contains
        // NUL, CR or LF.  Messages are queued and written serially; the queue
        // is dropped while not connected.  A line that exceeds the RFC 2812
        // limit is truncated with a warning.
        void send_raw(const std::string& line);
        void send_privmsg(const std::string& target, const std::string& text);
        void send_notice(const std::string& target, const std::string& text);
        // send_action() frames its text as CTCP, so a SOH in it throws as well.
        void send_action(const std::string& target, const std::string& text);
        void join_channel(const std::string& channel);   // throws if not a channel target
        // part_channel()'s reason is a trailing parameter, so spaces are legal
        // in it; NUL, CR or LF throw (see quit() for why they cannot be sent).
        void part_channel(const std::string& channel, const std::string& reason = std::string());
        void set_user_mode(const std::string& modes);    // e.g. "+i"

    private:
        enum class State {
            disconnected,
            connecting,
            registering,
            connected
        };

        // Network helpers.
        void do_resolve();
        void do_connect(const boost::asio::ip::tcp::resolver::results_type& endpoints);
        void do_read();
        void queue_line(const std::string& line);
        void send_nick_and_user();
        void process_lines();
        void handle_line(const std::string& line);
        void handle_disconnect();
        void schedule_reconnect();
        void schedule_rejoin(const std::string& channel);
        void reset_backoff();
        void close_stream();
        IrcStreamConfig make_stream_config() const;

        // Cancel a timer without reporting failure.  Cancellation is cleanup:
        // the timer may already have completed, and an exception from a
        // destructor would terminate the process.  Used by stop(), quit(), and
        // the destructor, where there is no caller to report an error to.
        static void cancel_timer(boost::asio::steady_timer& timer) noexcept;

        // Protocol handlers (one per handled command/numeric class).
        void handle_numeric(const std::vector<std::string>& params, int code);
        void handle_isupport(const std::vector<std::string>& params);
        void handle_ping(const std::vector<std::string>& params);
        void handle_join(const std::string& prefix, const std::vector<std::string>& params);
        void handle_kick(const std::string& prefix, const std::vector<std::string>& params);
        void handle_privmsg(const std::string& prefix, const std::vector<std::string>& params);
        void handle_notice(const std::string& prefix, const std::vector<std::string>& params);
        void handle_mode(const std::string& prefix, const std::vector<std::string>& params);
        void handle_nick(const std::string& prefix, const std::vector<std::string>& params);
        void handle_quit(const std::string& prefix, const std::vector<std::string>& params);
        void handle_ctcp(const std::string& sender, const std::string& target,
                         const std::string& text, bool to_channel);
        void try_alternate_nick();
        void attempt_nick_reclaim();
        void schedule_nick_reclaim();

        // The io_context the socket, resolver and timers run on.  Each
        // connection's socket and the queue that serialises its writes are
        // allocated from it when the connection is dialed.
        boost::asio::io_context& io_;

        Config config_;

        // The current connection's byte stream (plain TCP or TLS) and the
        // queue that serialises its writes (owned by the stream).  The stream
        // is replaced when a new connection is dialed, so a frame queued for
        // one connection can never be written to the next.  A stream from an
        // earlier connection stays alive until the last frame written to it
        // has completed (see WriteQueue).  Null until a connection is dialed.
        std::shared_ptr<IrcStream> stream_;

        boost::asio::ip::tcp::resolver resolver_;
        boost::asio::steady_timer timer_;         // reconnect / rejoin / join retry
        boost::asio::steady_timer close_timer_;   // graceful close after QUIT
        boost::asio::steady_timer reclaim_timer_; // periodic preferred-nick reclaim while displaced

        std::array<char, 4096> read_chunk_{};
        std::string line_buffer_;

        std::string current_nick_;
        std::string original_nick_;   // preferred nick; stays fixed once set from config
        std::string user_modes_;
        unsigned int alternate_attempt_ = 0;
        bool displaced_ = false;      // registered under a fallback; preferred nick is in use

        State state_ = State::disconnected;
        bool started_ = false;
        bool stopping_ = false;

        // Lifetime token for asynchronous handlers.
        //
        // Every completion handler this class arms -- a timer wait, the
        // resolve, the connect, the socket read, and each queued write -- takes
        // a copy of this token and returns without touching the client once the
        // token's flag is clear.  The destructor clears the flag before it
        // touches any other member, so a handler that the io_context still
        // holds for a destroyed client finds nothing to act on.  (cancel()
        // does not remove a handler: it completes it with operation_aborted,
        // which leaves it queued to run.)  A handler holds the token by value,
        // so the token outlives the client for as long as any handler that
        // checks it does.
        struct Lifetime
        {
            bool alive = true;
        };
        std::shared_ptr<Lifetime> lifetime_ = std::make_shared<Lifetime>();

        std::chrono::milliseconds current_backoff_;
        std::chrono::milliseconds kick_rejoin_backoff_;

        // Partially accumulated NAMES lists, keyed by channel, until each
        // channel's RPL_ENDOFNAMES completes the list.
        std::map<std::string, std::vector<std::string>> nicklists_;

        NicklistCallback nicklist_callback_;
        UserJoinCallback user_join_callback_;
    };
}

#endif
