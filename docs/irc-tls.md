# IRC over TLS: design and implementation plan

Status: draft for review
Scope: `lib/` (IrcClient, Platform, WriteQueue, Config), configuration schema, build framework, tests
Related: `docs/todo.md` ("ssl support for irc?"), `proposal.md` (Part 3, "IRC network"),
`protocol.md` (`networkParams.irc`)

---

## 1. Summary and recommendation

`dqvn::IrcClient` (lib/src/IrcClient.cpp) is a plain-TCP RFC 2812 client used for two things: a node joins
the network's discovery channel to advertise its addresses, and a client joins it to learn node addresses.
The connection carries no secrets, but it is the network's bootstrap path: an attacker who can modify it can
inject nicknames that decode to attacker-controlled addresses, and every node that joins the channel will
cache and dial them. Today the connection is unauthenticated plaintext on port 6667.

This document plans an optional TLS transport for `IrcClient` in three certificate policies:

1. **`noauth`** -- TLS for encryption only; the peer certificate is neither validated nor remembered.
2. **`tofu`** -- TLS with trust-on-first-use pinning: the first certificate seen for one endpoint
   (`host`, `port`, address) is remembered in local storage and every later connection to that endpoint must
   match it. A DNS name with several addresses (round-robin), each server with its own certificate, is
   supported: every endpoint is pinned independently on first use.
3. **`ca`** -- TLS with full chain and hostname validation against the operating system's own trust
   anchors (Linux bundle, macOS Keychain anchors, Windows ROOT certificate store).

Recommendation: implement all three. `dev` stays on `ca` (its server is already reached on 6697); `main` and
`test` move to `ca` for the beta and production releases (DQ3), and `tofu` remains available for operators
whose IRC server uses a self-signed certificate. `noauth` and `off` are for debugging only, and the choice
is always the operator's (DQ8).

Milestone placement is already recorded in `proposal.md` Part 10: **Milestone 5** carries "IRC Client: add
basic TLS support (unauthenticated)" (scenario 1 here), and **Milestone 11** ("Cross-platform
deployments/builds, Alpha release") carries "IRC Client: add full CA-verified TLS support, obtaining
certificates from OS store" (scenario 3). Scenario 2 (`tofu`) is not named in a milestone; it is the TLS
machinery of scenario 3 minus the platform trust-anchor work (Section 9), and is best landed with it.

The work is not large in protocol terms -- the IRC state machine, framing, and injection defenses are
unchanged -- but it does require (a) a transport seam in `IrcClient` so one code path serves a plain socket
and a TLS session, (b) a generalisation of `WriteQueue` so frames can be written to either, (c) a new
platform method that returns the OS trust anchors, (d) a TOFU pin store keyed per endpoint, (e) endpoint
iteration so a round-robin pool is usable, and (f) a build change to link libssl. Estimated total: **about
12 developer-days** (Section 9), of which roughly a quarter is tests and one sixth is the macOS and Windows
trust-anchor code, which cannot be compiled or exercised in this Linux development environment and must be
verified through CI.

Two project rules govern every line of the implementation and are called out as their own sections, because
they are easy to violate in TLS code: the IRC path stays **asynchronous** (Section 4.10) and **every**
libssl/libcrypto return value is checked and every failure handled (Section 4.11).

---

## 2. What exists today

### 2.1 IrcClient connection lifecycle

`IrcClient` (lib/include/IrcClient.h, lib/src/IrcClient.cpp, ~1200 lines) owns one connection's state and is
driven by a `boost::asio::io_context` passed to its constructor. The parts this plan touches:

| Member | Role |
| --- | --- |
| `std::shared_ptr<tcp::socket> socket_` | the current connection's socket, replaced on each attempt |
| `std::shared_ptr<dqvn::WriteQueue> writes_` | serialises outbound lines for that socket |
| `do_resolve()` | creates a fresh socket and queue, resolves `config_.server`, then calls `do_connect()` |
| `do_connect(endpoints)` | `boost::asio::async_connect()`, then registration (`NICK`/`USER`) and `do_read()` |
| `do_read()` | `socket_->async_read_some()`, framing on CRLF, `handle_line()` |
| `queue_line(line)` | CR/LF/NUL check, 510-octet clamp, CRLF append, then `writes_->send(socket_, ...)` |
| `close_socket()` | `socket_->close(ec)`, `writes_->clear()`, clear line buffer, reset state |
| `quit(reason)` | queues `QUIT`, waits on `close_timer_` (250 ms), then `close_socket()` |
| `connected()` / `attempt_nick_reclaim()` / `handle_disconnect()` | test `socket_ && socket_->is_open()` |

Every completion handler holds a `std::shared_ptr<Lifetime>` token (`lifetime_`) and the connection's socket
by value, so a handler that runs after the client (or its connection) is gone returns without touching
anything. That discipline must be preserved exactly: the TLS work adds a third object to hold (the stream),
and it is captured the same way.

Note that `do_connect()` hands the whole `resolver::results_type` to `boost::asio::async_connect()`, which
walks the endpoints itself and reports only the final outcome. TLS needs to know which endpoint it reached
(the pin is per endpoint) and needs to be able to fail one endpoint and try the next after a *handshake*
failure, so the TLS path iterates the endpoints itself (Section 6.2). Plain TCP keeps today's behaviour.

### 2.2 WriteQueue

`dqvn::WriteQueue` (lib/include/WriteQueue.h, lib/src/WriteQueue.cpp) is hard-coded to
`std::shared_ptr<boost::asio::ip::tcp::socket>`: each queued `Frame` holds the socket, and
`start_next()` calls `boost::asio::async_write(*socket, buffer(frame.data), handler)`. It is used by
`IrcClient`, by `lib/`'s `OutboundConnectionManager` (`socket_`, line 595 of the header), and by the node's
`PeerConnection`. Its write-ordering, byte/frame bounds, drop-on-closed-socket, and
report-failure-in-call-order behaviours are all covered by lib/tests/test_write_queue.cpp and must not
change.

### 2.3 Configuration and call sites

- `IrcSettings` (lib/include/Config.h, lib/src/config/Config.cpp) parses the `irc` object of a `networks`
  entry: `server`, `serverPort`, `channel`, `nickNodePrefix`, `nickClientPrefix`. It has **no** TLS field.
- `config-default.jsonc` nevertheless already carries a `"tls"` boolean in each network profile (`false` for
  `main` and `test`, `true` for `dev`). `IrcSettings::from_json()` ignores unknown keys, so the value is
  read by nobody, and `to_json()` does not write it back -- a config file round-tripped through `Config`
  silently loses it. Section 7 fixes this.
- Call sites that build an `IrcClient::Config`: `node/src/dqvn-node.cpp` (`start_irc_discovery()`, line 108)
  and `client/src/dqvn-client.cpp` (`discovery_irc_join()`, line 294).
- `lib/tests/irc-client-harness.cpp` is a manual, non-CI harness for talking to a real server.

### 2.4 Platform

`Platform` (lib/include/Platform.h) is the abstraction for OS-specific behaviour, with implementations in
`LinuxPlatform`/`MacOSPlatform` (both deriving from `PosixPlatform`) and `WindowsPlatform`. `Platform.cpp`
holds the only `#ifdef` selecting them. It already includes `<boost/asio/io_context.hpp>` and
`<boost/asio/ip/address.hpp>`, and it has no OpenSSL dependency. `Platform::config_directory()` is where
per-user state (the peer cache, the client cache, logs) lives; the TOFU pin store goes beside those.

### 2.5 Build

Third-party flags come from `makefiles/lib/*.mk`, queried with `pkgconf`. `makefiles/lib/crypto.mk` provides
`LIB_CRYPTO`/`INC_CRYPTO` from `pkgconf --libs libcrypto`; **nothing currently asks for libssl**. CI installs
`libssl-dev` (Linux), `openssl@3` (macOS, with `PKG_CONFIG_PATH` pointing at its pkgconfig directory), and
`mingw-w64-ucrt-x86_64-openssl` (Windows), so `pkgconf --libs libssl` resolves on all three platforms with
no CI package change. `lib/src/Makefile` links `libdqvn.so`; `makefiles/libdqvn.mk` propagates
`$(LIB_CRYPTO)` to anything linking `-ldqvn`.

---

## 3. Certificate policies

Four modes; one new enum, `dqvn::IrcTlsMode`, in lib/include/IrcStream.h:

```cpp
enum class IrcTlsMode
{
    off,        // plain TCP, exactly today's behaviour (the default)
    noauth,     // TLS, no certificate validation and no pinning  (scenario 1)
    tofu,       // TLS, certificate pinned per endpoint on first use (scenario 2)
    ca          // TLS, chain + hostname validated against the OS  (scenario 3)
};
```

| | `off` | `noauth` | `tofu` | `ca` |
| --- | --- | --- | --- | --- |
| Wire encrypted | no | yes | yes | yes |
| OpenSSL verify mode | n/a | `verify_none` | `verify_none` + own check | `verify_peer` |
| Chain validated | n/a | no | no | yes, against the OS store |
| Hostname checked | n/a | no | no (the pin is per endpoint) | yes, `host_name_verification` |
| Peer identity remembered | n/a | no | yes, SPKI SHA-256 per address | no (the CA is the authority) |
| Several addresses, several certs | n/a | works | works, each pinned on first use | works |
| Passive eavesdropper | sees all | blocked | blocked | blocked |
| Active MITM, first connect | succeeds | succeeds | succeeds (pins the attacker) | blocked |
| Active MITM, later connects | succeeds | succeeds | blocked once pinned | blocked |
| Server cert rotation | n/a | transparent | same key: transparent; new key: refused | transparent |
| Use for | local debugging | debugging only | self-signed servers | everything else |

Notes that must appear in the code comments and in `protocol.md`:

- **Never fall back.** A TLS failure must not be retried in plaintext; a downgrade fallback turns every
  mode above into `off` for an attacker who can reset the first TLS connection.
- `noauth` protects against a passive observer only. It is provided because it is the difference between
  "encrypted channel to a self-signed server" and "no channel at all" during bring-up, and because scenario
  1 was explicitly requested as a stepping stone to scenario 2. It must not be the shipped default, but it
  is not refused either: the operator's configuration is honoured (DQ8).
- `tofu` pins the **SubjectPublicKeyInfo** of one endpoint, not the certificate and not the name: an
  operator who renews a certificate with the same key (the common Let's Encrypt case) keeps working, while a
  new key on an already-pinned address is refused. The certificate's own digest is stored alongside the pin
  for diagnostics.
- `tofu` is keyed per **endpoint** (`host`, `port`, resolved address), not per host, because a round-robin
  pool normally has one certificate per server. Section 6.4 states the rules and the cost.
- `tofu` and `ca` are not exclusive in principle, but are treated as such here: a `ca` server needs no pin,
  and a pinned self-signed server has no chain to validate. Keeping them separate keeps each mode's
  failure mode understandable.
- Pinning deliberately does **not** use the peer cache (`PeerCache`, which already pins node public keys by
  address): that cache is keyed by `(network, Peer(address,port))` for dqvn node identities, and an IRC
  server is not a dqvn peer. The pin file also does not include the network name (DQ5).

---

## 4. Architecture

### 4.1 Overview

```
IrcClient                     protocol, framing, injection defenses, reconnect (unchanged)
  |
  |  std::shared_ptr<IrcStream> stream_
  |  std::shared_ptr<Lifetime>  lifetime_
  v
IrcStream (abstract)          async_connect / async_read_some / send / clear_writes /
  |                           async_shutdown / is_open / close / peer_address / description
  +-- TcpIrcStream            owns tcp::socket          + BasicWriteQueue<tcp::socket>
  +-- TlsIrcStream            owns ssl::stream<tcp::socket> + BasicWriteQueue<ssl::stream<tcp::socket>>
                                |
                                +-- endpoint iteration (round-robin, Section 6.2)
                                +-- TlsContext (ssl::context, mode, CA files)
                                +-- CertPinCache (per-endpoint TOFU pins, Section 4.6)
```

`IrcClient` keeps every protocol rule it has today; the only change is that its five network operations go
through one interface instead of a concrete socket and queue. The two implementations differ only in how
bytes move, and in what the TLS one does between the TCP connect and the first byte of protocol.

### 4.2 `IrcStream` (new: lib/include/IrcStream.h, lib/src/IrcStream.cpp)

```cpp
// One connection's byte stream: a plain TCP socket, or a TLS session over one.
// IrcClient drives every connection through this interface, so its protocol code
// is identical whichever transport is selected; only the type behind it changes.
//
// Lifetime rules match the socket it replaced: an implementation is created per
// connection attempt, is captured (by shared_ptr) by each operation in flight,
// and may be destroyed at any time -- everything it owns is kept alive by the
// operations still outstanding (see WriteQueue).
//
// Everything here is asynchronous (see Section 4.10 of docs/irc-tls.md): no
// method may block, and no completion handler may block.
class IrcStream
{
public:
    // Completion of a connect attempt, including the TLS handshake and whatever
    // certificate policy the mode applies.
    using ConnectHandler = std::function<void(const boost::system::error_code&)>;
    // Completion of one read or one frame write: the error, and the byte count.
    using IoHandler = std::function<void(const boost::system::error_code&, std::size_t)>;
    // Completion of an orderly close.
    using ShutdownHandler = std::function<void()>;

    virtual ~IrcStream() = default;

    // Dial the resolved endpoints in order until one connects and, on a TLS
    // stream, completes its handshake and certificate policy; the whole attempt
    // is bounded by IrcStreamConfig::connect_deadline and each handshake by
    // IrcStreamConfig::tls_handshake_timeout.  `on_connect` runs exactly once,
    // on the io_context, with the outcome of the attempt: success means the
    // transport is usable (is_open() is true), and a non-zero error means the
    // caller should close and reconnect.
    //
    // An empty endpoint list fails immediately with host_not_found.
    virtual void async_connect(const boost::asio::ip::tcp::resolver::results_type& endpoints,
                               ConnectHandler on_connect) = 0;

    // Read up to buffer.size() bytes into buffer.  Framing is the caller's.
    virtual void async_read_some(const boost::asio::mutable_buffer& buffer,
                                 IoHandler on_read) = 0;

    // Queue `frame` for writing, after every frame queued before it; `on_write`
    // is the WriteQueue callback (see WriteQueue.h for the drop/failure rules).
    virtual void send(std::string frame, IoHandler on_write) = 0;

    // Discard every queued frame (see WriteQueue::clear).
    virtual void clear_writes() = 0;

    // Begin an orderly close: for TLS, send close_notify and wait for the peer's
    // (bounded by the caller's timer); for plain TCP, complete at once.
    // `on_done` runs at most once, on the io_context.
    virtual void async_shutdown(ShutdownHandler on_done) = 0;

    // True once the transport is usable: the socket is open and, for TLS, the
    // handshake and the certificate policy have both succeeded.
    virtual bool is_open() const = 0;

    // Close the transport now, discarding buffered data.  Never throws; safe to
    // call from a destructor and safe to call twice.
    virtual void close() noexcept = 0;

    // "198.51.100.7:6697" for the log line (Util.h: format_address_port()).  On
    // a TLS stream this is the endpoint actually reached, which is also the pin
    // key; empty when no connection was established.
    virtual std::string peer_address() const = 0;

    // Extra detail for the log line: for TLS, the negotiated protocol, cipher and
    // the peer certificate subject; empty for plain TCP.
    virtual std::string description() const = 0;
};

// Connection parameters, filled in by IrcClient from its Config.
struct IrcStreamConfig
{
    std::string host;                                    // config.server
    uint16_t port = 6667;                                // config.port
    IrcTlsMode tls = IrcTlsMode::off;
    std::vector<std::string> tls_ca_files;               // extra PEM bundles, on top of the OS store
    std::string tls_pin_file;                            // empty = CertPinCache::cache_path()
    // Bound on one TLS handshake, so a server that accepts the TCP connection
    // and then stalls cannot hold the client forever.
    std::chrono::milliseconds tls_handshake_timeout{15000};
    // Bound on one whole attempt across every resolved endpoint, so a pool whose
    // members all stall cannot hold the client for endpoints * handshake_timeout.
    std::chrono::milliseconds connect_deadline{30000};
};

// Create the stream for one connection attempt.  Throws std::runtime_error if a
// TLS stream cannot be built (an unreadable tls_ca_files entry, an unusable pin
// store, a trust store that cannot be read); IrcClient treats that as a failed
// connection attempt and reconnects with backoff.
std::shared_ptr<IrcStream> make_irc_stream(boost::asio::io_context& io,
                                           const IrcStreamConfig& config);

// Testable endpoint walker.  TlsIrcStream uses this for every attempt; it is
// declared here so the tests can drive it with hand-built endpoints, which is
// the only deterministic way to exercise "first endpoint is broken, second is
// good" and "one address per pool member" (Section 8).  `stream` must be an
// unconnected TlsIrcStream; on success it is connected, handshaked and policy
// checked, and `deadline` bounds the whole walk.
class TlsIrcStream;   // defined below

namespace detail
{
    void try_endpoints(TlsIrcStream& stream,
                       const std::vector<boost::asio::ip::tcp::endpoint>& endpoints,
                       std::chrono::steady_clock::time_point deadline,
                       IrcStream::ConnectHandler on_connect);
}
```

Why an interface rather than `std::variant<std::shared_ptr<tcp::socket>, std::shared_ptr<ssl::stream<...>>>`
inside `IrcClient`: the variant would force a `std::visit` at each of the seven use sites (which reads worse
than the virtual call and pushes lambdas into the middle of the protocol code), and it would put the write
queue back in `IrcClient`, where it would need the same two-instantiation treatment anyway. The virtual call
cost is irrelevant here: IRC traffic is a handful of lines per second.

### 4.3 `TcpIrcStream`

A direct port of today's socket handling, with no behaviour change:

- ctor: `socket_ = std::make_shared<tcp::socket>(io); writes_ = std::make_shared<BasicWriteQueue<tcp::socket>>();`
- `async_connect()`: `boost::asio::async_connect(*socket_, endpoints, ...)`, as today (asio walks the
  endpoints; no per-endpoint policy applies to plain TCP);
- `async_read_some()`: `socket_->async_read_some(buffer, ...)`;
- `send()`: `writes_->send(socket_, std::move(frame), std::move(on_write))`;
- `clear_writes()`: `writes_->clear()`;
- `async_shutdown()`: invoke `on_done` (nothing to flush at the transport level);
- `is_open()`: `socket_->is_open()`; `close()`: `socket_->close(ec)` inside `try/catch`;
- `peer_address()`: from `socket_->remote_endpoint(ec)` when open, else empty;
- `description()`: `""`.

### 4.4 `TlsIrcStream`

Constructed with an `IrcStreamConfig`, a `boost::asio::ssl::context` and (for `tofu`) a
`CertPinCache`. Structure:

```cpp
class TlsIrcStream : public IrcStream, public std::enable_shared_from_this<TlsIrcStream>
{
    // ...
    boost::asio::io_context& io_;
    IrcStreamConfig config_;
    std::shared_ptr<boost::asio::ssl::context> context_;   // owned: see the note on sharing below
    CertPinCache pins_;                                    // loaded once per stream; only used by tofu
    std::shared_ptr<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>> stream_;
    std::shared_ptr<BasicWriteQueue<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>>> writes_;
    boost::asio::steady_timer attempt_timer_;               // connect_deadline / handshake_timeout
    std::string peer_address_;                              // canonical text of the IP we reached
    bool handshaked_ = false;
};
```

`async_connect()` in detail (this is the heart of all three scenarios):

1. Materialize the resolved endpoints into a `std::vector<tcp::endpoint>` and hand them to
   `detail::try_endpoints()` together with the attempt deadline (Section 6.2). The TCP connect happens on
   `stream_->lowest_layer()`, exactly as `TcpIrcStream` does it, so address-family fallback is unchanged --
   but it is now done one endpoint at a time, so a failure after the TCP connect is attributed to the
   endpoint it belongs to.
2. For each endpoint, on TCP connect success, **before** the handshake:
   - `stream_->set_verify_mode(...)` -- `ssl::verify_none` for `noauth`/`tofu`, `ssl::verify_peer` for
     `ca`. Set it on the **stream**, not the context: the context may be shared, and the mode is per
     connection.
   - for `ca`, `stream_->set_verify_callback(boost::asio::ssl::host_name_verification(config_.host))`.
     Section 6.3 describes exactly what that function object does; it is the reason the hostname check needs
     no hand-written code.
   - SNI, when `config_.host` is not an IP literal:
     `if (SSL_set_tlsext_host_name(stream_->native_handle(), config_.host.c_str()) != 1) { ...report and
     fail this endpoint... }`. The return value is checked and a failure reported with
     `ERR_error_string(ERR_get_error(), nullptr)` (Section 4.11).
   - arm `attempt_timer_` for `min(tls_handshake_timeout, time left in the attempt)`; on expiry, close the
     lowest layer, which cancels the handshake, and report `boost::asio::error::timed_out`.
3. `stream_->async_handshake(boost::asio::ssl::stream_base::client, handler)`.
4. On handshake failure: log the endpoint, `ec.message()`, `SSL_get_verify_result(handle)` rendered with
   `X509_verify_cert_error_string()`, and `ERR_error_string(ERR_get_error(), nullptr)` when
   `ERR_peek_error()` is non-zero; close the lowest layer and give the next endpoint a turn.
5. On success: `handshaked_ = true`; record `peer_address_` from `lowest_layer().remote_endpoint(ec)`,
   canonicalized (IPv6 textual form; a v4-mapped IPv6 address is unwrapped to its IPv4 form so a dual-stack
   socket does not produce two pin entries for one server). Read the peer certificate --
   `SSL_get1_peer_certificate(handle)` (OpenSSL 3 name; `SSL_get_peer_certificate` is the deprecated alias
   and would warn under `-Werror`), free it with `X509_free`. If it is null and the mode is `tofu`, fail
   this endpoint: a pin cannot be checked without a certificate. For `ca` it cannot be null (the handshake
   would have failed).
6. For `tofu`, apply the per-endpoint pin policy (Section 6.4); a mismatch fails this endpoint.
7. Call `on_connect` once, when every endpoint has been tried or one has succeeded.

`close()` closes the **lowest layer** (`stream_->lowest_layer().close(ec)`), which is what unblocks a
pending connect, handshake or read; there is no need for `SSL_shutdown` on the error path.

`async_shutdown()` calls `stream_->async_shutdown(handler)` with a completion handler that ignores the error
(an abrupt peer close is normal) and then invokes `on_done`. It is only called from `quit()`, after the QUIT
write has had its flush window (Section 5.5), so it never races a write in flight; a second concurrent
operation on an `ssl::stream` is not permitted (Section 4.10).

**Context sharing.** Each `TlsIrcStream` builds its own `ssl::context`, because the trust store differs per
connection (extra `tls_ca_files` in tests and in private-CA deployments) and because a node builds only one
client per advertised address. The OS trust anchors are read only in `ca` mode, and are not cached (DQ10), so
a `noauth` or `tofu` connection never touches the platform store at all. Reading the store is a local,
bounded operation performed once per attempt before any async work starts (Section 4.10); on Windows it is
the enumeration of the ROOT store, which is the expensive part, and it is retried no sooner than the
reconnect backoff. If profiling ever shows context construction mattering, OpenSSL 1.1.0+ allows a
per-connection store (`SSL_set1_verify_cert_store`) over a shared context, and the anchor read can be cached
behind a function-local static; both are noted as future work, not planned here.

### 4.5 `WriteQueue` generalisation

`WriteQueue` becomes a template over the stream type, with the existing name preserved as an alias so no
existing caller changes:

```cpp
// lib/include/WriteQueue.h
template <typename Stream>
class BasicWriteQueue : public std::enable_shared_from_this<BasicWriteQueue<Stream>>
{
public:
    // Shipped defaults, matching node/client writeQueueMaxBytes /
    // writeQueueMaxFrames in config-default.jsonc.
    static constexpr std::size_t kDefaultMaxBytes = 256 * 1024;
    static constexpr std::size_t kDefaultMaxFrames = 512;

    using WriteCallback = std::function<void(const boost::system::error_code&, std::size_t)>;

    BasicWriteQueue(std::size_t max_bytes = kDefaultMaxBytes,
                    std::size_t max_frames = kDefaultMaxFrames);
    void send(std::shared_ptr<Stream> socket, std::string frame, WriteCallback on_write = nullptr);
    // ... clear(), empty(), size(), bytes(), discarded() unchanged ...

private:
    struct Frame {
        std::shared_ptr<Stream> socket;
        std::string data;
        WriteCallback on_write;
    };
    // ... unchanged ...
};

// The plain-TCP queue the node, OutboundConnectionManager and the unit tests use.
using WriteQueue = BasicWriteQueue<boost::asio::ip::tcp::socket>;

// The two instantiations are compiled once, in WriteQueue.cpp; every other
// translation unit refers to them.
extern template class BasicWriteQueue<boost::asio::ip::tcp::socket>;
extern template class BasicWriteQueue<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>>;
```

Changes inside the implementation are mechanical and small:

- `WriteQueue::` becomes `BasicWriteQueue<Stream>::` throughout lib/src/WriteQueue.cpp;
- the header gains `#include <boost/asio/ssl/stream.hpp>` and `<boost/asio/ip/tcp.hpp>`;
- add two explicit instantiations at the end of WriteQueue.cpp:
  `template class BasicWriteQueue<boost::asio::ip::tcp::socket>;` and
  `template class BasicWriteQueue<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>>;`
- `send()`'s liveness test `socket->is_open()` is already valid for both types (`ssl::stream` has no
  `is_open()`, but `basic_socket` does and `ssl::stream::lowest_layer()` returns it) -- use
  `socket->lowest_layer().is_open()` and note why in a comment. `async_write(*socket, ...)` works unchanged
  for both: `ssl::stream` is an AsyncWriteStream whose writes go through the TLS engine.

If the reviewer prefers not to have `WriteQueue.h` pull in the Asio SSL headers, the alternative is to move
the template bodies into `WriteQueue.h` (header-only) and delete the explicit instantiations; the cost is
recompiling ~170 more lines in each including translation unit. The `extern template` form is recommended
because the existing translation unit is already written and reviewed.

### 4.6 `CertPinCache` (new: lib/include/CertPinCache.h, lib/src/CertPinCache.cpp)

Modelled on `ClientCache` (lib/src/ClientCache.cpp): one JSON document in the platform configuration
directory, written through `Platform::write_file_atomic()` (which gives mode 0600 on POSIX), loaded
tolerantly (a missing or corrupt file is an empty store plus a warning, never a startup failure).

The store is **two-level**: a host and port, and, under it, one pin per address seen for that host. This is
what makes a DNS round-robin pool usable: every server in the pool is pinned on its own first use, and each
server's key is then required to stay the same (Section 6.4).

```cpp
// One pinned TLS identity for one endpoint of an IRC server.
struct CertPin
{
    std::string spki_sha256;   // base64 (no padding) of SHA-256 over the DER SubjectPublicKeyInfo
    std::string cert_sha256;   // base64 of SHA-256 over the DER certificate (diagnostics only)
    std::string subject;       // X509_NAME_oneline() rendering (diagnostics)
    int64_t not_after = 0;     // certificate expiry, unix seconds (diagnostics)
    int64_t pinned_at = 0;     // when the pin was stored, unix seconds
    int64_t last_seen_at = 0;  // most recent successful connection (diagnostics)
};

// Trust-on-first-use pins for TLS IRC servers, keyed by host and port and then by
// the address the connection actually reached.  `address` is the canonical
// textual form of an IP literal, with a v4-mapped IPv6 address unwrapped to its
// IPv4 form ("192.0.2.10", not "::ffff:192.0.2.10"), so one server yields one
// entry however it was reached.
//
// Stored as <configdir>/irc-cert-pins.json:
//
//   {
//     "irc.example.net:6697": {
//       "addresses": {
//         "192.0.2.10": {
//           "spkiSha256": "3f786850e387550fdab836ed7e6dc881de23001b",
//           "certSha256": "0bb1e0f1e1f7e4f3...",
//           "subject": "CN=irc.example.net",
//           "notAfter": 1798761600,
//           "pinnedAt": 1764547200,
//           "lastSeenAt": 1764633600
//         },
//         "2001:db8::10": {
//           "spkiSha256": "9c1185a5c5e9fc54612808977ee8f548b2258d31",
//           ...
//         }
//       }
//     }
//   }
//
// TOFU invariant, as in ClientCache: store_if_absent() only ever inserts an
// address that is not already present.  A caller that finds a stored pin compares
// it itself and refuses the connection on a mismatch; nothing here overwrites or
// "updates" a pin, so a server that changes its key is refused rather than
// silently re-pinned.  Clearing is a deliberate operator action: forget_address()
// for one pool member, forget_host() for all of them, or delete the file.
class CertPinCache
{
public:
    // <configdir>/irc-cert-pins.json, in Platform::config_directory().
    static std::string cache_path();

    // Load the pins from `path`, or from cache_path() when empty.
    explicit CertPinCache(const std::string& path = std::string());
    ~CertPinCache();

    // The pin recorded for one endpoint, or nullopt when that address of
    // `host:port` has never been seen.
    std::optional<CertPin> pin(const std::string& host, uint16_t port,
                               const std::string& address) const;

    // Every address pinned for `host:port`, in address order.  Used to log a
    // pool in one line and to tell "new address, known key" from "new address,
    // unknown key" (Section 6.4).
    std::vector<std::pair<std::string, CertPin>> pins_for(const std::string& host,
                                                          uint16_t port) const;

    // Record the pin for one endpoint on first use.  Returns true and writes the
    // file when the address had no pin; returns false and writes nothing when it
    // has one (matching or not -- the mismatch is the caller's to reject).
    bool store_if_absent(const std::string& host, uint16_t port,
                         const std::string& address, const CertPin& pin);

    // Update the diagnostic last-seen timestamp and certificate details of an
    // existing pin.  Never changes spki_sha256 (see the TOFU invariant).
    void touch(const std::string& host, uint16_t port, const std::string& address,
               int64_t now);

    // Remove one address's pin, or every address's pin for the host.  Returns
    // true when something was removed.
    bool forget_address(const std::string& host, uint16_t port, const std::string& address);
    bool forget_host(const std::string& host, uint16_t port);

    // Write the store to disk, immediately.  Best-effort; never throws.
    void save() const;
};

// SHA-256 over the DER SubjectPublicKeyInfo, base64 (no padding), plus the
// certificate's own digest, subject and expiry.  Throws std::runtime_error if
// libcrypto fails.  Exposed for the tests.
CertPin pin_from_certificate(X509* cert);

// The TOFU decision for one endpoint (Section 6.4), exposed so the tests can
// exercise the whole matrix without a network (test 14).  `cert` is the peer
// certificate; the result is what the decision was, and the store is updated
// when a pin is recorded.
enum class TofuDecision
{
    pinned,               // first use of this endpoint: the pin was stored
    pinned_with_warning,  // first use, and this host has no other endpoint with this key
    accepted,             // this endpoint's stored pin matches
    rejected              // this endpoint's stored pin differs
};
TofuDecision tofu_check_and_pin(CertPinCache& pins, const std::string& host, uint16_t port,
                                const std::string& address, X509* cert);
```

The host is used as given in the configuration (not reverse-resolved and not lower-cased beyond the
configuration's own spelling), and the port is the configured port, so the key is stable across DNS changes.
Address literals are stored as they appear (`198.51.100.7:6697`).

### 4.7 Platform: the OS trust anchors

Add to `Platform` (lib/include/Platform.h) one method, implemented by all three backends:

```cpp
// The operating system's own trust anchors: the CA certificates the operator's
// platform trusts and updates, as DER-encoded X.509 blobs, in the OS's order.
//
// This exists so a TLS connection can be validated against the system store --
// not a CA bundle shipped with dqvn or installed beside OpenSSL.  On Linux that
// is the distribution's bundle (read through OpenSSL's own default paths, so
// SSL_CERT_FILE and SSL_CERT_DIR still apply); on macOS it is the Keychain's
// system anchors; on Windows it is the ROOT certificate store.
//
// Returns an empty vector when the platform has no readable store (an empty
// trust store simply fails every verification).  Throws std::runtime_error when
// the store exists but cannot be read at all: the caller logs it at error level
// and fails the connection, which is the only mode that uses this method (DQ2).
virtual std::vector<std::vector<uint8_t>> system_ca_certificates() const = 0;
```

Returning DER blobs rather than taking a `boost::asio::ssl::context&` keeps `Platform.h` free of OpenSSL and
TLS types (it currently has neither) and keeps the OS-specific work in the platform class where the project
requires it. The caller in `TlsIrcStream` adds them to the context's store, in `ca` mode only:

```cpp
// TlsContext.cpp (file-local helper)
X509_STORE* store = SSL_CTX_get_cert_store(context.native_handle());
if (store == nullptr) {
    throw std::runtime_error(std::string("TlsContext: SSL_CTX_get_cert_store failed: ") +
                             ERR_error_string(ERR_get_error(), nullptr));
}
// Read once per connection attempt, in ca mode only (DQ2, DQ10).  Throws if the
// store cannot be read; the caller logs at error level and fails the attempt.
const std::vector<std::vector<uint8_t>> anchors =
    dqvn::Platform::instance().system_ca_certificates();
std::size_t unparseable = 0;
for (const std::vector<uint8_t>& der : anchors) {
    const unsigned char* p = der.data();
    X509* cert = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
    if (cert == nullptr) {
        // A blob the OS returned but OpenSSL cannot parse: skip it (counted, and
        // reported once below) rather than failing the whole store.
        ERR_clear_error();
        ++unparseable;
        continue;
    }
    if (X509_STORE_add_cert(store, cert) != 1) {
        // A duplicate (X509_R_CERT_ALREADY_IN_HASH_TABLE) is expected: the same
        // root can appear in several stores or bundle entries.  Any other error
        // is likewise non-fatal here, so it is cleared rather than thrown.
        ERR_clear_error();
    }
    X509_free(cert);
}
if (unparseable != 0) {
    Log::warn() << "tls: " << unparseable << " of " << anchors.size()
                << " system trust anchors could not be parsed";
}
```

Every one of those calls is checked (Section 4.11). The anchors are not cached in the process (DQ10): the
IRC client connects once and stays connected, so the read happens at most once per attempt, and the
reconnect backoff bounds how often a failing attempt can repeat it.

### 4.8 API verification

The API claims this section rests on were checked by compiling and running a throwaway program (not part of
the repository) against the toolchain this workspace builds with -- Boost 1.83 and OpenSSL 3.5.9 on Linux:

- `BasicWriteQueue<Stream>` instantiates and compiles over both `boost::asio::ip::tcp::socket` and
  `boost::asio::ssl::stream<boost::asio::ip::tcp::socket>`, using `lowest_layer().is_open()` and a plain
  `boost::asio::async_write()` on the stream;
- `ssl::context`, `ssl::stream::set_verify_mode`/`set_verify_callback` with
  `boost::asio::ssl::host_name_verification`, and `SSL_set_tlsext_host_name(handle, host)` all compile;
  `SSL_get_version()` reports `TLSv1.3` on a constructed (unconnected) stream;
- `X509_STORE_set_default_paths()` + `X509_STORE_get0_objects()`/`X509_OBJECT_get0_X509()` + `i2d_X509()`
  returned **148** trust anchors for this machine's store, and feeding those DER blobs through
  `SSL_CTX_get_cert_store()` + `d2i_X509()` + `X509_STORE_add_cert()` populates a context's store;
- an SPKI digest via `X509_get_X509_PUBKEY()` + `i2d_X509_PUBKEY()` + `EVP_Digest(EVP_sha256())` produces
  a 32-byte pin, and `EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1")` plus `X509V3_EXT_conf_nid()`
  builds a self-signed certificate with DNS and IP SANs in memory, which is what the test support layer
  needs.

The parts of the plan that remain unverified are the macOS and Windows trust-anchor implementations
(T6, T7), which cannot be compiled here at all.

### 4.9 Alternatives considered

- **`std::variant` of the two stream types inside `IrcClient`.** Seven `std::visit` sites and lambdas
  inside the protocol code, and the write queue would still need templating.
- **`ssl::stream<tcp::socket&>` over a socket the client keeps.** Relies on a reference next-layer, which
  is unusual, and writes still have to reach the TLS engine through the queue.
- **`Platform::add_system_ca_certs(boost::asio::ssl::context&)`.** Simplest on Linux, but pulls
  OpenSSL/TLS types into `Platform.h` (included by ~40 translation units), puts TLS policy in the platform
  class, and re-enumerates the Windows store for every context.
- **A CA-bundle path list (`/etc/ssl/certs/...`).** Not "OS-provided" on macOS (Keychain) or Windows
  (store), and it would hard-code distribution paths.
- **Hand-written verify callbacks (`X509_VERIFY_PARAM_set1_host` / `SSL_set1_host`).** Equivalent checks,
  but they need the OpenSSL-native API and do not compose with asio's verify-callback interface; see
  Section 6.3 for what the Boost helper does line by line.
- **Pinning per host rather than per endpoint.** Simpler store, but a round-robin pool with one certificate
  per server would be refused from the second member onwards, which is the case this plan must support.
- **Using the peer cache for pins.** It is keyed by dqvn peer identity and address for node keys; an IRC
  server is not a dqvn peer.
- **Falling back to plaintext when TLS fails.** A downgrade attack; explicitly rejected (Section 3).

### 4.10 Async I/O discipline

The IRC service is asynchronous today and must stay that way. Every rule below applies to all new code in
this plan (it is also a checklist item, Section 12).

- Every network operation is started on the `io_context` and completes through a handler: `async_resolve`,
  `async_connect`, `async_handshake`, `async_read_some`, `async_write` (through `BasicWriteQueue`),
  `async_shutdown`, and `steady_timer::async_wait` for every timeout. No blocking connect, read, write, or
  handshake; no `SSL_do_handshake()` loop; no timeout implemented with a sleep or a poll.
- No completion handler may block. In particular, no `std::this_thread::sleep_for`, no synchronous DNS, no
  waiting on a future, and no waiting for another thread. The event loop dispatches nothing while a handler
  runs, so blocking in one stalls every client on that context (the node runs several).
- The error_code overloads of asio operations are used, never the throwing ones, and failures are routed to
  the caller's handler: a failed `async_handshake` becomes the connect completion's error; a failed read
  becomes `handle_disconnect()`; a failed write is reported through the write queue's callback.
- One operation of each kind per stream at a time. `ssl::stream` permits one read and one write
  concurrently but does not permit two writes, a write alongside `async_shutdown`, or a `async_handshake`
  alongside anything: the write queue owns writes, `IrcClient` owns the single read, and `async_shutdown` is
  only started from `quit()` after the flush window (Section 6.5).
- `close()` is the way to unblock a pending operation (it completes the operation with
  `operation_aborted`); it is safe from any handler, is `noexcept`, and must not be called concurrently with
  a *new* operation being started on the same stream.
- The handlers keep the existing lifetime-token discipline: each holds `std::shared_ptr<Lifetime>`, the
  stream, and, for the endpoint walk, the shared state of the attempt, and returns immediately if the token
  is clear or the stream is no longer the client's current one.
- Deliberate exception, and the only synchronous I/O in the plan: building the `ssl::context` (loading
  `tls_ca_files`, and in `ca` mode reading the OS trust anchors) and reading or writing the small pin file.
  These are local, bounded operations performed before the attempt's first async operation starts, never
  network I/O, and never inside a completion handler. If profiling ever shows the Windows trust-store
  enumeration mattering, it moves to a worker thread whose result is delivered with `boost::asio::post`
  onto the io_context (noted as future work, DQ10).
- The tests obey the same rule: they drive real asynchronous I/O with `io_context::run_for()` and wait on
  conditions, never on sleeps.

### 4.11 libssl/libcrypto call discipline

TLS code is mostly error handling, and a missed return value is how a connection that should have been
refused gets accepted. The rule for this plan:

- **Every** libssl/libcrypto call whose return value can indicate failure is checked, and every failure is
  handled: by throwing a descriptive `std::runtime_error` with `ERR_error_string()`, by logging at error
  level and failing the connection attempt, or by clearing the error stack when the condition is benign and
  understood. Nothing is ignored because "it cannot fail in practice".
- The whole error stack is captured **immediately** after the failing call, before any other OpenSSL call
  (which may clear or append to it), and the reason is rendered into a local buffer with
  `ERR_error_string_n(buf, sizeof(buf), err)`. The tree's existing code passes `nullptr` as the buffer,
  which uses a single static buffer; the new TLS code prefers the `_n` form because more than one thread may
  be running an io_context in a node process.
- Error-stack hygiene: call `ERR_clear_error()` before an operation whose failure is deliberately tested,
  and after handling an expected failure, so a stale error is never misattributed to the next call.
- Nothing leaks on any path, including early returns and exception paths. The tree's style is explicit
  frees (`X509_free`, `OPENSSL_free`, `BIO_free`, `EVP_PKEY_free`, `CFRelease`,
  `CertFreeCertificateContext`, `CertCloseStore`), so every allocation gets a matching free on every path;
  a small RAII holder is acceptable where it is clearer, but the rule is the same.

The calls this plan adds or newly exercises, with the value that means failure (the implementer should treat
this as the review checklist for the diff):

- `SSL_set_tlsext_host_name(ssl, name)`: fails when it does not return 1. Report with `ERR_error_string` and
  fail the endpoint.
- `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)`: fails when it returns 0. Throw (context
  construction).
- `SSL_CTX_get_cert_store(ctx)`: fails when it returns NULL. Throw.
- `X509_STORE_add_cert(store, cert)`: fails when it returns 0, which includes a duplicate. Clear the error
  stack: a duplicate (`X509_R_CERT_ALREADY_IN_HASH_TABLE`) is expected, and is counted separately from a
  real error.
- `d2i_X509(NULL, &p, len)`: fails when it returns NULL. Clear the error stack, skip the blob, count it, and
  warn once.
- `i2d_X509`, `i2d_X509_PUBKEY`: fail when they return <= 0. Throw.
- `X509_digest`, `EVP_Digest`: fail when they do not return 1. Throw.
- `X509_get_X509_PUBKEY`, `X509_get_subject_name`, `X509_getm_notBefore`/`notAfter`: may return NULL. Throw:
  a malformed certificate is an error.
- `SSL_get1_peer_certificate(ssl)`: returns NULL when the peer sent no certificate. Fail the endpoint in
  `tofu`; impossible in `ca`. The reference it returns must be freed with `X509_free`.
- `SSL_get_verify_result(ssl)`: not `X509_V_OK` after a failed handshake. Log
  `X509_verify_cert_error_string()` alongside the error code; this call sets no error stack of its own.
- `SSL_get_version`, `SSL_get_cipher_name`: may return NULL. Render as "unknown"; never dereference.
- `X509_check_host`, `X509_check_ip_asc`: return 1 for a match, 0 for no match, -1 for an internal error,
  and -2 for malformed input. Treat anything but 1 as "not verified", and log the value so a -1 is not
  mistaken for a plain mismatch.
- `X509_STORE_get0_objects`, `sk_X509_OBJECT_num`: a NULL stack and a negative count are both possible.
  Check both before iterating.
- `SecTrustCopyAnchorCertificates`, `SecCertificateCopyData`: fail on an OSStatus other than
  `errSecSuccess`, or a NULL result. Throw, releasing anything already acquired on that path.
- `CertOpenStore`, `CertEnumCertificatesInStore`: the first fails on NULL; for the second, NULL means either
  end of store or a real error, distinguished by `GetLastError()`. Warn and try the next store, and
  `CertCloseStore` on every path.
- `SSL_shutdown` / an `async_shutdown` completion: an error or 0 at shutdown is normal (the peer may close
  abruptly); log it at debug rather than treating it as a connection failure.

---

## 5. Detailed changes by file

| File | Change | Size |
| --- | --- | --- |
| lib/include/WriteQueue.h, lib/src/WriteQueue.cpp | template over `Stream`, alias, instantiations | +40 |
| lib/include/IrcStream.h, lib/src/IrcStream.cpp | new: interface, streams, endpoint walk, factory | +750 |
| lib/include/CertPinCache.h, lib/src/CertPinCache.cpp | new: per-endpoint TOFU pin store | +280 |
| lib/include/Platform.h | `system_ca_certificates()` | +20 |
| lib/src/LinuxPlatform.cpp | OpenSSL default paths + store walk | +50 |
| lib/include/MacOSPlatform.h, lib/src/MacOSPlatform.cpp | Security framework anchors | +70 |
| lib/include/WindowsPlatform.h, lib/src/WindowsPlatform.cpp | ROOT store enumeration | +95 |
| lib/include/IrcClient.h, lib/src/IrcClient.cpp | transport seam, config fields, validation | +70, edits |
| lib/include/Config.h, lib/src/config/Config.cpp | `IrcSettings::tls` and friends | +70 |
| lib/src/config/config-default.jsonc, protocol.md | schema | +12 |
| node/src/dqvn-node.cpp, client/src/dqvn-client.cpp | pass the mode through | +15 |
| makefiles/lib/openssl_ssl.mk (new), lib/src/Makefile | libssl, new sources | +30 |
| makefiles/libdqvn.mk, lib/tests/Makefile | transitive libssl, new test file | +10 |
| lib/tests/support/test_cert.cpp, test_support.h | in-memory test certificates | +220 |
| lib/tests/mock_irc_server.h (new), test_irc_client.cpp | shared mock server, TLS, multi-endpoint | +350 |
| lib/tests/test_irc_tls.cpp (new) | the TLS suite | +1100 |

### 5.1 WriteQueue

As in Section 4.5. Keep the existing comments (they explain the ordering and drop rules) and change only
the type names, plus one new comment on `lowest_layer()` usage and one on the explicit instantiations.
`lib/tests/test_write_queue.cpp` needs no change: `dqvn::WriteQueue` still names the plain-TCP queue.

### 5.2 IrcStream

As in Sections 4.2 to 4.4 and 6.2. Implementation notes worth repeating in the code:

- `TlsIrcStream::async_read_some()` on a TLS stream can complete with
  `boost::asio::ssl::error::stream_truncated` when the peer closes without `close_notify`. IrcClient's read
  handler treats `eof` and `connection_reset` as an orderly close and everything else as an error; a
  truncation is deliberately left in the "error" bucket, because silently accepting it is exactly the
  truncation attack TLS 1.3 removed renegotiation to prevent.
- `detail::try_endpoints()` is a free function rather than a member so the tests can call it with
  hand-built endpoints (Section 8). It shares one small attempt state with its handlers: the index of the
  endpoint being tried, a "finished" flag so it reports exactly once whatever sequence of failures or
  timeouts occurs, and the caller's `ConnectHandler`. The deadline and handshake timers are the stream's
  `attempt_timer_`, re-armed per endpoint.
- `peer_address_` is recorded after a successful TCP connect (not after the handshake), so a handshake
  failure can still name the endpoint it belongs to in the log and in the pin decision.
- The canonical form of the peer address comes from
  `boost::asio::ip::address::to_string()` with `boost::asio::ip::v4_mapped` unwrapped first:
  `if (addr.is_v6() && addr.to_v6().is_v4_mapped()) addr = make_address_v4(v4_mapped, addr.to_v6());`

### 5.3 CertPinCache

As in Section 4.6 and 6.4. Pure libcrypto/JSON/filesystem work: `X509_get_X509_PUBKEY` +
`i2d_X509_PUBKEY` + `EVP_Digest(EVP_sha256())` for the pin, `X509_digest` for the certificate digest,
`X509_NAME_oneline` for the subject, `ASN1_TIME_diff`/`ASN1_TIME_to_tm` for the expiry, `Base64.h` for the
encoding (the library already has base64url), nlohmann/json for the document,
`Platform::write_file_atomic()` for the write, `Platform::create_directories()` for the parent. Every one of
those returns is checked (Section 4.11).

### 5.4 Platform

- `Platform.h`: the declaration in Section 4.7, plus `<cstdint>`/`<vector>` (already included).
- `LinuxPlatform.cpp` (the only platform CI and the unit tests exercise):

```cpp
std::vector<std::vector<uint8_t>>
LinuxPlatform::system_ca_certificates() const
{
    // Ask OpenSSL for its own default locations rather than hard-coding
    // distribution paths.  On every Linux distribution OpenSSL's compiled-in
    // paths point at the OS package's bundle (/etc/ssl/certs/ca-certificates.crt
    // on Debian/Ubuntu, /etc/pki/tls/certs/ca-bundle.crt on RHEL/Fedora), and
    // X509_STORE_set_default_paths() honours SSL_CERT_FILE and SSL_CERT_DIR,
    // which operators and test harnesses use to override the store.
    X509_STORE* store = X509_STORE_new();
    if (store == nullptr)
        throw std::runtime_error(...);
    if (X509_STORE_set_default_paths(store) != 1) {
        const std::string reason = ERR_error_string(ERR_get_error(), nullptr);
        X509_STORE_free(store);
        throw std::runtime_error("LinuxPlatform::system_ca_certificates: " + reason);
    }
    std::vector<std::vector<uint8_t>> result;
    // Walk the store's objects.  Both the stack and its count are checked: a NULL
    // stack is possible and sk_X509_OBJECT_num() returns a negative value for it.
    STACK_OF(X509_OBJECT)* objects = X509_STORE_get0_objects(store);
    const int count = objects == nullptr ? 0 : sk_X509_OBJECT_num(objects);
    for (int i = 0; i < count; ++i) {
        X509_OBJECT* object = sk_X509_OBJECT_value(objects, i);
        if (object == nullptr || X509_OBJECT_get_type(object) != X509_LU_X509)
            continue;
        X509* cert = X509_OBJECT_get0_X509(object);
        if (cert == nullptr)
            continue;
        const int len = i2d_X509(cert, nullptr);
        if (len <= 0) {
            ERR_clear_error();
            continue;
        }
        std::vector<uint8_t> der(static_cast<size_t>(len));
        unsigned char* p = der.data();
        if (i2d_X509(cert, &p) != len) {
            ERR_clear_error();
            continue;
        }
        result.push_back(std::move(der));
    }
    X509_STORE_free(store);
    return result;
}
```

- `MacOSPlatform.cpp`: read the Keychain's anchors with the Security framework and hand back DER blobs.

```cpp
#include <Security/Security.h>       // OS-specific header: belongs only in this .cpp
#include <CoreFoundation/CoreFoundation.h>

std::vector<std::vector<uint8_t>>
MacOSPlatform::system_ca_certificates() const
{
    // SecTrustCopyAnchorCertificates() is the documented API for the system's
    // trust anchors (it is not marked deprecated in Apple's current
    // documentation: https://developer.apple.com/documentation/security/
    // sectrustcopyanchorcertificates(_:)).  The debug build uses -Werror, so if a
    // future SDK marks it deprecated the warning has to be handled here
    // deliberately rather than appearing as a build break.
    CFArrayRef anchors = nullptr;
    const OSStatus status = SecTrustCopyAnchorCertificates(&anchors);
    if (status != errSecSuccess || anchors == nullptr) {
        if (anchors != nullptr)
            CFRelease(anchors);
        throw std::runtime_error("MacOSPlatform::system_ca_certificates: "
                                 "SecTrustCopyAnchorCertificates failed");
    }
    std::vector<std::vector<uint8_t>> result;
    const CFIndex count = CFArrayGetCount(anchors);
    result.reserve(count > 0 ? static_cast<size_t>(count) : 0);
    for (CFIndex i = 0; i < count; ++i) {
        SecCertificateRef cert =
            static_cast<SecCertificateRef>(const_cast<void*>(CFArrayGetValueAtIndex(anchors, i)));
        if (cert == nullptr)
            continue;
        CFDataRef der = SecCertificateCopyData(cert);   // +1 reference
        if (der == nullptr)
            continue;
        const UInt8* bytes = CFDataGetBytePtr(der);
        const CFIndex len = CFDataGetLength(der);
        if (bytes != nullptr && len > 0)
            result.emplace_back(bytes, bytes + len);
        CFRelease(der);
    }
    CFRelease(anchors);
    return result;
}
```

  The macOS build then needs `-framework Security -framework CoreFoundation` (Section 5.8).
  (`Security/Security.h` in a `.cpp` is exactly where the project's no-OS-specific-includes-outside-Platform
  rule expects it.) The `CFArrayGetCount() <= 0` case is handled: an empty anchor list returns an empty
  vector rather than failing.

- `WindowsPlatform.cpp`: enumerate the ROOT certificate stores.

```cpp
#include <windows.h>
#include <wincrypt.h>       // CertOpenStore, CertEnumCertificatesInStore, ...

std::vector<std::vector<uint8_t>>
WindowsPlatform::system_ca_certificates() const
{
    // Machine and current-user ROOT stores, in that order.  The machine store is
    // where Windows keeps the OS roots; the current-user store is where an
    // operator's own CA (a corporate TLS-inspection root, or a private CA) is
    // installed, and a browser would trust it too, so it is included.
    const DWORD locations[] = { CERT_SYSTEM_STORE_LOCAL_MACHINE, CERT_SYSTEM_STORE_CURRENT_USER };
    std::vector<std::vector<uint8_t>> result;
    for (const DWORD location : locations) {
        HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                         location | CERT_STORE_READONLY_FLAG, L"ROOT");
        if (store == nullptr) {
            Log::warn() << "platform: ROOT store at location " << location
                        << " could not be opened (" << ::GetLastError() << ")";
            continue;
        }
        PCCERT_CONTEXT context = nullptr;
        while ((context = CertEnumCertificatesInStore(store, context)) != nullptr) {
            // pbCertEncoded/pcbCertEncoded is the certificate's DER encoding.
            if (context->pbCertEncoded != nullptr && context->cbCertEncoded > 0) {
                result.emplace_back(context->pbCertEncoded,
                                    context->pbCertEncoded + context->cbCertEncoded);
            }
        }
        // CertEnumCertificatesInStore() returning NULL means either "end of
        // store" or a real failure; GetLastError() distinguishes them, and a
        // failure is logged rather than silently returning a short list.
        const DWORD enum_error = ::GetLastError();
        if (enum_error != CRYPT_E_NOT_FOUND && enum_error != ERROR_SUCCESS) {
            Log::warn() << "platform: ROOT store enumeration failed (" << enum_error << ")";
        }
        CertCloseStore(store, 0);
    }
    return result;
}
```

  `crypt32` must be added to the Windows link (`-lcrypt32`); `libdqvn_LIBS_windows` already exists for
  `-liphlpapi`. No `#ifdef` gymnastics: the file is compiled only on Windows, and `Platform.cpp`'s single
  selection `#ifdef` is untouched.

### 5.5 IrcClient

lib/include/IrcClient.h:

- add `#include <IrcStream.h>` (for `IrcTlsMode` and `IrcStreamConfig`); drop `#include <WriteQueue.h>`
  (no longer used directly) -- or keep it if the header still names `WriteQueue`, which it will not;
- `Config` gains:

```cpp
    // Transport security for the IRC connection.  See docs/irc-tls.md for what
    // each mode does and does not protect against.  `off` is the default so an
    // existing configuration keeps its current behaviour, and the operator's
    // choice is honoured as written (including `noauth`).
    IrcTlsMode tls = IrcTlsMode::off;
    // Extra PEM trust anchors, added to the operating system's own store in
    // `ca` mode (a private CA for a private IRC server).  Empty is the norm.
    std::vector<std::string> tls_ca_files;
    // The trust-on-first-use pin store, used by `tofu` mode only.  Empty means
    // CertPinCache::cache_path() in the platform configuration directory; tests
    // point it at a scratch file.
    std::string tls_pin_file;
    // Bounds on one attempt: the handshake for a single endpoint, and the whole
    // endpoint list (a round-robin pool may resolve to several addresses).
    std::chrono::milliseconds tls_handshake_timeout = std::chrono::milliseconds(15000);
    std::chrono::milliseconds connect_deadline = std::chrono::milliseconds(30000);
```

- private members: `std::shared_ptr<boost::asio::ip::tcp::socket> socket_` becomes
  `std::shared_ptr<IrcStream> stream_`; `std::shared_ptr<dqvn::WriteQueue> writes_` is deleted (the queue
  lives in the stream);
- the class comment gains a paragraph on the transport ("Security: ... The connection may be plain TCP or
  TLS; see IrcStream and docs/irc-tls.md.  A TLS connection is never downgraded to plaintext, and every
  network operation stays asynchronous.").

lib/src/IrcClient.cpp (the mechanical part, site by site):

- `~IrcClient()`: `socket_->close(ec)` becomes `stream_->close()`.
- `quit()`: the `socket_ && socket_->is_open()` test becomes `stream_ && stream_->is_open()`; the
  `close_timer_` handler first calls `stream_->async_shutdown(...)` (re-arming the same timer for 500 ms as
  the bound), then `close_stream()`.
- `connected()`: `state_ == connected && socket_ && socket_->is_open()` becomes the same test on `stream_`.
- `do_resolve()`: builds `stream_ = make_irc_stream(io_, stream_config_)` inside a `try`; a throw is logged
  and routed to `handle_disconnect()`, so a bad CA file or an unusable pin store becomes a normal retry with
  backoff rather than a crash.
- `do_connect()`: `boost::asio::async_connect(*sock, ...)` becomes `stream_->async_connect(endpoints, ...)`;
  the success log line adds `stream_->peer_address()` and `stream_->description()`.
- `do_read()`: `sock->async_read_some(boost::asio::buffer(read_chunk_), ...)` becomes the same call on
  `stream_`.
- `attempt_nick_reclaim()`: `socket_->is_open()` becomes `stream_->is_open()`.
- `queue_line()`: `writes_->send(socket_, std::move(out), cb)` becomes `stream_->send(std::move(out), cb)`.
- `close_socket()` (renamed `close_stream()`): `socket_->close(ec); writes_->clear();` becomes
  `stream_->clear_writes(); stream_->close();`.

The lifetime discipline is preserved by capturing `std::shared_ptr<IrcStream> stream = stream_;` in each
handler and comparing it with `stream_` before acting (exactly as `sock != socket_` does today), so a read,
write or connect left over from a superseded attempt still returns without touching the current one.

`validate_config()` gains:

- `tls` is an enum, so only the combination rules need checking: `tls_ca_files` entries must be non-empty
  strings, and `tls_pin_file` must not contain NUL/CR/LF (it is a path, and it reaches the filesystem, not
  the wire);
- `tls_handshake_timeout` and `connect_deadline` must both be positive, and `connect_deadline` should not be
  smaller than `tls_handshake_timeout` (a deadline shorter than one handshake would make the attempt unable
  to succeed on any endpoint).

### 5.6 Config and schema

lib/include/Config.h, `IrcSettings`: add

```cpp
        // Transport security for the discovery connection, and the optional
        // extra trust anchors and pin-store path (see docs/irc-tls.md).  Stored
        // in the config file as "tls" (a string), "tlsCaFile" and "tlsPinFile".
        dqvn::IrcTlsMode tls = dqvn::IrcTlsMode::off;
        std::vector<std::string> tls_ca_files;
        std::string tls_pin_file;
```

lib/src/config/Config.cpp:

- `IrcSettings::to_json()` writes `"tls"` as the mode string, and `tlsCaFile`/`tlsPinFile` only when set
  (matching how the optional nick prefixes are handled);
- `IrcSettings::from_json()` reads `"tls"`, accepting **either** a string (`"off"`, `"noauth"`, `"tofu"`,
  `"ca"`) **or** a boolean for compatibility with the value already shipped in `config-default.jsonc`:

```cpp
    // The key started life as a boolean ("tls": true/false) before the modes
    // existed; both spellings are accepted so an operator's existing file keeps
    // working.  true means "validate against the OS store" (the mode a boolean
    // could not distinguish from "pin the certificate").
    if (j.contains("tls") && !j["tls"].is_null()) {
        if (j["tls"].is_boolean())
            settings.tls = j["tls"].get<bool>() ? dqvn::IrcTlsMode::ca : dqvn::IrcTlsMode::off;
        else if (j["tls"].is_string()) {
            if (!dqvn::irc_tls_mode_from_string(j["tls"].get<std::string>(), settings.tls)) {
                throw std::invalid_argument(
                    "IrcSettings: \"tls\" must be \"off\", \"noauth\", \"tofu\" or \"ca\"");
            }
        } else {
            throw std::invalid_argument("IrcSettings: \"tls\" must be a string or a boolean");
        }
    }
```

  `tlsCaFile` accepts a string or an array of strings; `tlsPinFile` a string.

lib/src/config/config-default.jsonc: describe the modes in a comment on the `tls` key of each network.
Shipped values: `dev` is `"tls": "ca"` on port 6697, which is what `true` already meant there; `main` and
`test` stay `"tls": "off"` on port 6667 until the beta and production releases, when they become `"ca"`
(and move to 6697 if their servers offer TLS there) -- the operator-visible change is one line per network,
so it is made deliberately at release time rather than now (DQ3).

protocol.md: extend the `networkParams.irc` example with `"tls": "ca"` and a sentence naming the four
values.

### 5.7 Node and client call sites

`node/src/dqvn-node.cpp` (`start_irc_discovery()`) and `client/src/dqvn-client.cpp`
(`discovery_irc_join()`): thread the new `IrcSettings` fields into `IrcClient::Config`. The node's function
takes `server`, `server_port` and `channel` as separate arguments today; pass the whole
`const dqvn::config::IrcSettings&` instead (or add a `tls`/`tls_ca_files`/`tls_pin_file` set of parameters),
and set:

```cpp
        config.tls = settings.tls;
        config.tls_ca_files = settings.tls_ca_files;
        config.tls_pin_file = settings.tls_pin_file;
```

Log the mode once per client, so an operator can see from the log whether discovery is protected:
`Log::info() << "irc: connecting to " << server << ":" << port << " (" << irc_tls_mode_to_string(mode) << ")"`.

### 5.8 Build

New `makefiles/lib/openssl_ssl.mk`, mirroring `crypto.mk` (which stays as it is, since libcrypto is still
linked separately):

```make
LIB_SSL := $(shell pkgconf --libs libssl || echo __PKGCONF_FAILED__)
ifeq ($(LIB_SSL),__PKGCONF_FAILED__)
    $(error pkgconf failed for libssl: pkgconf --libs libssl)
endif
INC_SSL := $(shell pkgconf --cflags libssl || echo __PKGCONF_FAILED__)
ifeq ($(INC_SSL),__PKGCONF_FAILED__)
    $(error pkgconf failed for libssl: pkgconf --cflags libssl)
endif
```

`lib/src/Makefile`:

- `include $(TOPDIR)/makefiles/lib/openssl_ssl.mk`;
- add `IrcStream.cpp CertPinCache.cpp` to `libdqvn_CXXFILES`;
- add `$(LIB_SSL)` to `libdqvn_LIBS` (before or after `$(LIB_CRYPTO)`; order is irrelevant for shared
  libraries, but `-lssl -lcrypto` is the conventional order);
- add `libdqvn_LIBS_macos += -framework Security -framework CoreFoundation` (these do not come from
  `pkgconf --libs libssl`; CoreFoundation is pulled in by Security, but naming both is clearer);
- add `libdqvn_LIBS_windows += -lcrypt32`.

`makefiles/libdqvn.mk`: add `$(LIB_SSL)` to `LIB_DQVN` beside `$(LIB_CRYPTO)`, so node, client and the test
binaries link libssl through the same path they already link libcrypto. (On Windows this becomes an import
library dependency of `libdqvn.dll`; the runner's MSYS2 environment provides `libssl-3-x64.dll` on `PATH`,
as it already does for `libcrypto-3-x64.dll`.)

`lib/tests/Makefile`: add `test_irc_tls.cpp` to `dqvn-lib-test$E_CXXFILES`. No new link flags: `LIB_DQVN`
already carries libcrypto and now libssl. The harness gains `--tls MODE`, `--tls-ca-file PATH` and
`--tls-pin-file PATH`.

CI: no package changes needed (`libssl-dev`, `openssl@3` with `PKG_CONFIG_PATH`, and
`mingw-w64-ucrt-x86_64-openssl` are already installed). The macOS job is the one that will exercise the
Security.framework code; the Windows job the crypt32 code. Only the macOS entry is enabled in
`.github/workflows/buildAction.yml` today (the Windows entry is commented out), so any Windows verification
must be run by the maintainer with that job re-enabled, or done locally in MSYS2.

---

## 6. Connection and handshake sequence

### 6.1 Attempt (all modes)

1. `IrcClient::do_resolve()` builds a fresh stream (`make_irc_stream`) and resolves the host, as today.
2. `IrcClient::do_connect()` calls `IrcStream::async_connect(endpoints, cb)`.
3. `TcpIrcStream`: `async_connect` walks the endpoints through asio exactly as today. `TlsIrcStream`:
   `detail::try_endpoints()` walks them itself, and for each one does the TCP connect on `lowest_layer()`,
   then SNI, verify mode and callback, then the handshake (Section 6.2), then the certificate policy
   (Sections 6.3 and 6.4).
4. On success the callback runs `send_nick_and_user()` and `do_read()`, exactly as today; the transport is
   never mentioned again by the protocol code.
5. On failure `handle_disconnect()` runs: state `disconnected`, stream closed, reconnect scheduled with the
   existing exponential backoff (`reconnect_delay` to `reconnect_max_delay`). A TLS failure and a TCP
   failure therefore look the same to the rest of the client, which is what keeps a permanently broken
   server from wedging the node, and keeps the other discovery paths (cache, DNS seeds, fallback seeds)
   working (DQ2, DQ6).

### 6.2 Endpoint iteration and the per-attempt deadline

One DNS name commonly resolves to several addresses (round-robin), and in a pool each member may have its
own certificate. The TLS path therefore evaluates endpoints one at a time, so that a failure is attributed
to the endpoint it came from and the next endpoint can be tried:

```
try_endpoints(endpoints, deadline, on_connect):
  if endpoints is empty: on_connect(host_not_found); return
  for i in 0..endpoints.size()-1:
      if now >= deadline: break
      address = canonical(endpoints[i].address())          // v4-mapped unwrapped
      arm the timer for min(handshake_timeout, deadline - now)
      connect lowest_layer to endpoints[i]:
          error  -> debug log (address, ec); continue       // try the next endpoint
          ok     -> peer_address_ = format(address, port)
                    set SNI / verify mode / verify callback (Section 4.4 step 2)
                    async_handshake:
                        error -> warn log (address, ec, verify result); close; continue
                        ok    -> apply the mode's certificate policy:
                                   ca:   nothing further (already enforced by the handshake)
                                   tofu: the per-endpoint pin rules (Section 6.4)
                                         fail -> error log; close; continue
                                         pass -> done
                                   noauth: nothing further
                                 cancel the timer; on_connect(success); return
  cancel the timer
  on_connect(last error, or timed_out if only the deadline stopped us)
```

Rules and rationale:

- **Continue after a policy failure.** A pool member whose certificate no longer matches its pin (or, in
  `ca` mode, whose certificate is expired or wrong-named) should not make discovery impossible while its
  peers are healthy. Each such failure is logged at error level with the address, and the walk moves on; if
  the walk ends with only policy failures, the client reconnects on the backoff schedule, so a genuinely
  substituted pool keeps being reported rather than being retried in a tight loop. (This is OQ1 in
  Section 10: the alternative is to fail the whole attempt on the first policy failure.)
- **The deadline bounds the whole walk.** Without it, `endpoints * handshake_timeout` is the worst case
  (a pool of four stalling members would hold an attempt for a minute). The timer is armed per endpoint for
  `min(handshake_timeout, deadline - now)`, so both bounds are honoured and the failure names what expired.
- **Cancellation is by closing the lowest layer**, which completes the pending connect or handshake with
  `operation_aborted`; the walk's shared state marks the attempt finished so a late completion cannot start
  a second handshake or report twice (the same discipline `IrcClient` already uses with `lifetime_`).
- **The chosen endpoint is logged** at info level, with its address, so an operator can see which pool
  member answered and correlate it with the pin file.
- Plain TCP is unchanged: `TcpIrcStream` keeps handing the whole list to `boost::asio::async_connect()`,
  and the OS connect timeout applies per endpoint (the missing overall bound there is DQ7, filed as
  issue #4).
- The walk is in `detail::try_endpoints()` (declared in IrcStream.h) so the tests can drive it with a
  hand-built endpoint list; that is the only deterministic way to test "first endpoint broken, second
  good", since a real resolver's answer order is not ours to control (Section 8).

### 6.3 Verification (mode `ca`)

- `ssl::verify_peer` plus `ssl::host_name_verification(config_.host)`.
- Trust store: OS anchors from `Platform::system_ca_certificates()` (Section 4.7) plus every file in
  `config_.tls_ca_files` (`context.load_verify_file(path)`, whose error-code form is used and checked; the
  constructor converts a failure into the `std::runtime_error` `make_irc_stream` documents).
- The handshake fails on an expired certificate, an unknown issuer, a chain error, or a name mismatch; the
  failure is logged with `X509_verify_cert_error_string(SSL_get_verify_result(handle))`, which names the
  exact check that failed (for example `certificate has expired` or
  `Hostname mismatch, certificate is not valid for 'irc.example.net'`).

**What `boost::asio::ssl::host_name_verification` actually does.** It is a function object
(`boost/asio/ssl/host_name_verification.hpp`, available since Boost 1.73, and the project's floor is 1.83
per DQ4) installed as the stream's verify callback. Its whole implementation is short enough to state, which
is why this plan uses it rather than hand-written verification:

- It is called by OpenSSL for every certificate in the chain, with `preverified` telling it what chain
  validation concluded. It returns false immediately when `preverified` is false, so it can never rescue a
  certificate whose chain OpenSSL already rejected: expiry, unknown issuer, bad signature, and purpose
  checking all remain OpenSSL's job (during the handshake OpenSSL verifies the chain for the SSL server
  purpose, so a certificate that is not valid for server authentication is rejected before this callback is
  consulted).
- It inspects `X509_STORE_CTX_get_error_depth(ctx.native_handle())` and returns true for `depth > 0`, so
  only the leaf certificate (depth 0) is name-checked. Issuer names are not re-checked; the chain builder
  has already matched issuer to subject.
- It classifies the configured host itself, with `boost::asio::ip::make_address(host)`. If the host parses
  as an IP address it checks the certificate with `X509_check_ip_asc(cert, host, 0)`, that is against the
  certificate's `iPAddress` subjectAltName entries only (a literal IP in the CN is not accepted, which
  matches RFC 6125 and current practice). Otherwise it checks with
  `X509_check_host(cert, host, host.size(), 0, &peername)`, that is against the `dNSName` subjectAltName
  entries, with OpenSSL's default flags: a wildcard in the leftmost label matches (`*.example.com` matches
  `irc.example.com`), and OpenSSL falls back to the CN only when the certificate carries no `dNSName` SAN at
  all.
- It returns true only for a result of 1 ("match"). `X509_check_host`/`X509_check_ip_asc` return 0 for no
  match, -1 for an internal error and -2 for malformed input, all of which fail the handshake. The failure
  arrives as a handshake error from `async_handshake`, with `SSL_get_verify_result()` reporting
  `X509_V_ERR_HOSTNAME_MISMATCH` and the asio error code carrying the message.
- It does **not** set SNI, and it does **not** install `X509_VERIFY_PARAM_set1_host` on the connection; SNI
  is set separately (Section 4.4 step 2) and is a routing hint only, never an input to verification.
- It does not look at validity dates, key usage, or extended key usage; those are chain checks that OpenSSL
  performs itself.
- Because OpenSSL calls it from inside the handshake, the callback must not throw: an exception crossing
  OpenSSL's C frames is undefined behaviour. `host_name_verification` is a plain function object that cannot
  throw, which is a second reason to prefer it to a hand-written callback.
- Round-robin: the check is a property of the **name**, so every member of a pool may present a different
  certificate as long as each one is valid for the configured hostname. Nothing here compares the address
  against the certificate, which would break exactly the vhosted pools this plan must support.
- The equivalent OpenSSL-native alternative, `SSL_set1_host(ssl, host)` or
  `X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), host, 0)`, makes OpenSSL itself fail the chain with
  `X509_V_ERR_HOSTNAME_MISMATCH` (and applies on session resumption, which the callback path does not).
  It is not chosen here because it needs the OpenSSL-native handle and does not compose with asio's verify
  callback; if the reviewer prefers it, it is a two-line change in the same place, with the same
  user-visible behaviour.

### 6.4 Pinning (mode `tofu`)

The pin key is the endpoint: the configured host, the configured port, and the canonical text of the IP
address the TCP connection actually reached (with a v4-mapped IPv6 address unwrapped to IPv4).

For each endpoint, with `pin = pin_from_certificate(peer_cert)`:

- **The endpoint has no pin:** `store_if_absent(host, port, address, pin)`, and log at info that this is
  first use of this endpoint, with the fingerprint and subject. If the host already has pins for other
  addresses and none of them has this SPKI, add a warning line naming the new key: this address presented a
  key never seen for this host (a new pool member, a DNS change, or something worse). Continue either way.
- **The endpoint has a pin and the SPKIs are equal:** log at debug with the subject and expiry, so an
  upcoming renewal is visible; `touch()` the entry. Continue.
- **The endpoint has a pin and the SPKIs differ:** log at **error** with both fingerprints, both subjects,
  the address, the pin file path, and the instruction "delete this address's entry to re-pin" (naming
  `forget_address`/the JSON path). Close the connection and report the failure for this endpoint; the walk
  moves to the next endpoint (Section 6.2), and if none is left the client reconnects on the backoff
  schedule (DQ6). The connection is never continued on a mismatch.
- **The pin file is present but unparseable:** the store loads as empty with a warning, so the first
  certificate seen is pinned. This is local file corruption, not a remote condition.

Why per endpoint rather than per host, and what it costs:

- A round-robin pool is normally several servers behind one name, each with its own key and often its own
  certificate. Pinning "the first certificate seen for the host" would refuse every other member from the
  second connection onwards, and pinning "any of the keys seen for the host" would still refuse a pool
  whose members have distinct keys. Per-endpoint pinning keeps the useful property -- a given server may not
  change its key unnoticed -- while letting a pool have as many distinct certificates as it has members.
- The cost, stated plainly: an address not seen before is trusted on first use, exactly as the very first
  connection is. An attacker who can influence DNS *and* answer on a new address therefore gets pinned once
  (the warning line above is the only signal). This is inherent to trust-on-first-use; `ca` mode does not
  have this weakness and is preferred wherever the server has a CA-issued certificate (Section 11).
- Renewal with the same key is transparent (the pin is the SPKI); renewal with a new key is refused on that
  address until an operator clears it. For a pool, an operator clears one address
  (`forget_address`) rather than the whole host.
- The comparison is a plain string comparison of public fingerprints; no constant-time comparison is needed,
  because neither value is secret and there is no oracle to attack.
- Nothing about a certificate is trusted before the comparison: the subject and SANs are recorded for
  diagnostics only and never used to accept a connection in this mode.

### 6.5 Graceful close

`quit(reason)` keeps today's shape: queue `QUIT`, arm `close_timer_` for 250 ms. On expiry it now calls
`stream_->async_shutdown(...)`, which sends `close_notify` for TLS (and completes immediately for plain TCP),
and re-arms the same timer for 500 ms as the bound; whichever happens first, `close_stream()` runs. The net
effect is that a TLS server sees an orderly IRC quit followed by an orderly TLS close, and a wedged server
cannot delay shutdown past 750 ms. `async_shutdown` is only started once the write queue has drained (or the
flush window has expired), so it never races a write in flight.

### 6.6 Logging

- One info line per attempt with the mode, and (for TLS) the endpoint reached, the negotiated protocol, the
  cipher and the peer certificate subject from `description()`.
- One debug line per endpoint skipped, with the address and the reason (connect error, handshake error,
  policy failure), so a pool that partially works is diagnosable.
- Warnings/errors carry `ec.message()`, the OpenSSL verify result, and `ERR_error_string` detail, per
  Section 4.11.
- No key material is ever logged; fingerprints and subjects (public data) are the most that appears.

---

## 7. Configuration schema

Before (what `config-default.jsonc` ships today; `IrcSettings` ignores `tls`, and rewriting the file drops
the key):

```jsonc
      "irc": {
        "server": "irc.ruvolo.net",
        "serverPort": 6697,
        "tls": true,
        "channel": "#dqvn-peers-dev",
        "nickNodePrefix": "dq__",
        "nickClientPrefix": "dq_"
      },
```

After:

```jsonc
      "irc": {
        "server": "irc.ruvolo.net",
        "serverPort": 6697,
        // Transport security: "off" (plain TCP), "noauth" (TLS, certificate
        // ignored), "tofu" (TLS, certificate pinned per endpoint on first use) or
        // "ca" (TLS, validated against the operating system's trust anchors).  A
        // boolean is still accepted: true is "ca", false is "off".
        "tls": "ca",
        "tlsCaFile": null,     // extra PEM trust anchor(s): a path, or an array of paths
        "tlsPinFile": null,    // pin store path; null = <configdir>/irc-cert-pins.json
        "channel": "#dqvn-peers-dev",
        "nickNodePrefix": "dq__",
        "nickClientPrefix": "dq_"
      },
```

Validation rules (thrown as `std::invalid_argument`, per the file's existing style): `tls` is one of the
four strings or a boolean; `tlsCaFile` is a string or an array of non-empty strings; `tlsPinFile` is a
non-empty string when present. The `main` and `test` profiles keep `"tls": "off"` with this change and move
to `"ca"` for the beta and production releases (DQ3).

The TOFU pin file (Section 4.6) is derived state, one entry per host and port, and one pin per address
under it:

```json
{
  "irc.example.net:6697": {
    "addresses": {
      "192.0.2.10": {
        "spkiSha256": "3f786850e387550fdab836ed7e6dc881de23001b",
        "certSha256": "0bb1e0f1e1f7e4f3",
        "subject": "CN=irc.example.net",
        "notAfter": 1798761600,
        "pinnedAt": 1764547200,
        "lastSeenAt": 1764633600
      },
      "2001:db8::10": {
        "spkiSha256": "9c1185a5c5e9fc54612808977ee8f548b2258d31",
        "certSha256": "1d5c2f1a4b3e6d7c",
        "subject": "CN=irc.example.net",
        "notAfter": 1798761600,
        "pinnedAt": 1764548100,
        "lastSeenAt": 1764633600
      }
    }
  }
}
```

An operator who needs to re-pin one pool member deletes that address's object (or calls `forget_address`);
to re-pin the whole pool, deletes the host's entry (or calls `forget_host`). The node and the client share
the file (both run as the same user), so a pin learned by one is honoured by the other.

---

## 8. Tests

Per `CLAUDE.md`, tests live in `lib/tests/`, must not be tautologies, must stay under 2000 lines per file
(`test_irc_client.cpp` is already at 2022 lines, so the TLS suite goes in its own file), and must let two
users on one host run tests concurrently: the mock server binds port 0 (a kernel-assigned port, as
`MockIrcServer` does today) and every file path is created with `dqvn_test::TempDir` and
`dqvn_test::create_unique_file()`.

### 8.1 Test support additions

`lib/tests/support/test_cert.cpp` (+ declarations in `test_support.h`): certificates generated **in memory**
with libcrypto, so no `openssl` binary and no temp files are involved.

```cpp
    // A certificate and its private key, both PEM.
    struct TestCert
    {
        std::string cert_pem;
        std::string key_pem;
    };

    // A self-signed certificate for `common_name`, valid for `days`, with the
    // given DNS and IP subjectAltNames.  Uses an EC P-256 key: key generation is
    // microseconds rather than the ~100 ms an RSA-2048 key costs, which matters
    // because every TLS test makes its own.
    TestCert make_self_signed_cert(const std::string& common_name,
                                   const std::vector<std::string>& dns_sans,
                                   const std::vector<std::string>& ip_sans,
                                   int days = 3650);

    // A CA certificate (basicConstraints CA:TRUE) and a leaf certificate signed
    // by it, with `days` validity for the leaf (a negative value produces an
    // already-expired leaf, for the expiry test).
    TestCert make_test_ca(const std::string& common_name, int days = 3650);
    TestCert make_ca_signed_cert(const TestCert& ca, const std::string& common_name,
                                 const std::vector<std::string>& dns_sans,
                                 const std::vector<std::string>& ip_sans,
                                 int days = 3650);
```

Implementation notes: `EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1")` (fast; the OpenSSL 3
convenience function), `X509_new()`, `X509_set_version(x, 2)` (v3), a nonzero serial from
`ASN1_INTEGER_set(X509_get_serialNumber(x), n)`, `X509_gmtime_adj()` for notBefore/notAfter, and extensions
via `X509V3_EXT_conf_nid(nullptr, nullptr, nid, value)`:
`"basicConstraints=critical,CA:TRUE"` and `"keyUsage=critical,keyCertSign,cRLSign"` for a CA,
`"basicConstraints=critical,CA:FALSE"`, `"keyUsage=critical,digitalSignature"`,
`"extendedKeyUsage=serverAuth"` and `"subjectAltName=DNS:localhost,IP:127.0.0.1"` for a leaf. Every
libcrypto call is checked and reported with `ERR_error_string`, as the project requires.

The support archive needs no new link flags: its objects reference libcrypto symbols, which the test binary
already links through `$(LIB_DQVN)`.

`lib/tests/mock_irc_server.h` (new): move `MockIrcServer` out of `test_irc_client.cpp` unchanged apart from
an optional TLS mode and an explicit bind address, so both suites share one server. TLS is added as an
`ssl::context` member used when set: the accepted socket is moved into an `ssl::stream<tcp::socket>`,
`async_handshake(server)` runs, and the read/send paths become
`boost::asio::async_read_some`/`async_write` on either type through a small internal branch. The bind
address matters because the round-robin tests need two servers at one port on two addresses (`127.0.0.1`
and `::1`): the mock takes the address to bind (defaulting to today's `127.0.0.1`) and, for the second
server, the port the first one was given. Two extra modes are needed for the endpoint-walk tests:

- **accept-then-close**: accept the TCP connection and close it without a handshake, which is what a broken
  pool member looks like to the client;
- **accept-then-stall**: accept and never respond, which is what the per-attempt deadline is for.

The server keeps its lifetime-token and `ops_in_flight` bookkeeping verbatim; that machinery is what lets
these tests destroy a client mid-handshake and run the leftover completions safely. For the round-robin
tests, two `MockIrcServer` instances are used at once (one per address, each with its own certificate),
which the existing lifetime handling already supports; tests 12 and 25 below note how the client is pointed
at each of them in turn.

### 8.2 Test list (`lib/tests/test_irc_tls.cpp`)

Mode `off` and validation:

1. `testConfigValidationTls` -- unknown mode string, empty path in `tlsCaFile`, non-positive handshake
   timeout, and a `connect_deadline` smaller than `tls_handshake_timeout` are rejected by
   `IrcClient::validate_config()`; each mode string round-trips through `irc_tls_mode_to_string`/
   `irc_tls_mode_from_string`.
2. `testPlainModeUnchanged` -- with `tls = off` against the existing plain mock, registration and join work
   (this is the regression guard for the transport refactor; most of `test_irc_client.cpp` also covers it).

Scenario 1 (`noauth`):

3. `testNoAuthConnectsAndRegisters` -- TLS mock with a self-signed cert; the client registers, receives
   `001`, joins, and the mock (decrypting) sees exactly the `NICK`/`USER`/`JOIN` it expects.
4. `testNoAuthAcceptsUntrustedAndExpiredCert` -- same with an expired self-signed cert: the connection
   still completes. This documents the mode rather than asserting a bug, and is what distinguishes it from
   `ca`.
5. `testNoAuthQuitIsOrderly` -- `quit()` produces `QUIT` followed by a clean TLS shutdown; the mock's
   `async_read_some` completes with `eof` rather than an error.

Scenario 2 (`tofu`), per endpoint:

6. `testTofuPinsOnFirstUse` -- after the first connection the pin file exists, is valid JSON, and has one
   entry for `127.0.0.1:<port>` under `"<host>:<port>" -> addresses`, whose `spkiSha256` equals the value
   the test computes from the mock's certificate.
7. `testTofuAcceptsMatchingPin` -- a second client instance (fresh `IrcClient`, same pin file, same server
   certificate) connects and registers.
8. `testTofuRejectsChangedKey` -- the mock is restarted with a **different** key on the same address (same
   subject, same SANs); the client never sends `NICK` to it, and the pin file is unchanged.
9. `testTofuAcceptsRenewedCertWithSameKey` -- the mock presents a freshly issued certificate with the same
   key: accepted, because the pin is the SPKI. This is the renewal case.
10. `testTofuPinFileCorruptIsIgnored` -- a pin file containing garbage: the client logs a warning, the store
    loads empty, and the first certificate is pinned (the connection still works).
11. `testTofuSurvivesRestart` -- the pin file written by one `IrcClient` is honoured by a second one built
    after the first is destroyed.
12. `testTofuRoundRobinPinsEachAddress` -- two mock servers, one bound to `127.0.0.1:<port>` and one to
    `[::1]:<port>` (the same port, taken from the first mock; different keys, and the same certificate
    subject), driven through `detail::try_endpoints` with the matching hand-built endpoint so the order is
    the test's choice: first `[127.0.0.1:<port>]`, then `[::1:<port>]`. Both connections are accepted, and
    the pin file ends with two address entries under the one `localhost:<port>` key.
13. `testTofuRejectsChangedKeyOnOneAddressOnly` -- with both addresses pinned, restart only the `::1` mock
    with a new key: a walk over `[::1:<port>]` is refused, and a walk over `[127.0.0.1:<port>]` is still
    accepted, which is the per-endpoint independence the pool case needs.
14. `testTofuDecisionMatrix` -- `tofu_check_and_pin()` is exercised directly over the matrix, asserting on
    its returned `TofuDecision` rather than on log text: new address with a new key (`pinned_with_warning`
    when the host has other pins), new address with a key already pinned for another address (`pinned`),
    known address with the same key (`accepted`), known address with a different key (`rejected`).
15. `testTofuV4MappedAddressIsCanonicalized` -- a pin stored for `192.0.2.7` is found when the same
    certificate arrives over a connection whose peer reports `::ffff:192.0.2.7`, so one server yields one
    entry however it is reached.
16. `testTofuNewAddressWithUnknownKeyWarns` -- the warning outcome for a second address presenting a key
    never seen for that host (asserted on `TofuDecision::pinned_with_warning`, not on the log).

Scenario 3 (`ca`):

17. `testCaAcceptsCertSignedByTrustedCa` -- mock serves a certificate signed by a test CA whose PEM is
    written to a scratch file and passed as `tls_ca_files`; `config.server` is `localhost` (SAN DNS) and the
    client connects and registers.
18. `testCaAcceptsIpSan` -- the same, with the client configured for `127.0.0.1` and a certificate carrying
    an IP SAN, so the `X509_check_ip_asc` path is covered.
19. `testCaRejectsSelfSigned` -- the certificate is not chained to the configured CA: no `NICK` is sent.
20. `testCaRejectsHostnameMismatch` -- certificate valid for `other.example`: rejected, and the verify
    result names the mismatch (assert on the walk's error and on the absence of registration).
21. `testCaRejectsExpiredCert` -- expired leaf: rejected.
22. `testCaUnreadableCaFileIsARetryableFailure` -- `tls_ca_files` names a nonexistent file: the client does
    not throw out of `start()`; it logs at error level and retries with backoff, and the process stays
    healthy.

Endpoint iteration (the round-robin machinery, driven through `detail::try_endpoints` with hand-built
endpoint lists, so the order is deterministic):

23. `testEndpointWalkSkipsBrokenEndpoints` -- three endpoints: (a) a closed port, (b) a server that accepts
    and closes before the handshake, (c) the good TLS mock. The client ends up registered on (c), and the
    walk reports the two earlier failures.
24. `testEndpointWalkHonoursTheDeadline` -- a stalling endpoint followed by a good one: with a short
    `connect_deadline` the first is abandoned and the second used. With only the stalling endpoint, the walk
    fails at the deadline (bounded), and the client backs off rather than spinning.
25. `testCaPoolSkipsBadMember` -- first endpoint presents an expired certificate, second a good one: the
    client registers through the second, and the first is logged at debug as skipped.

Shared behaviour:

26. `testTlsHandshakeFailureDoesNotSpin` -- mock accepts TCP and then closes without a handshake: over a
    bounded drive window the client makes at most the expected number of attempts (backoff respected) and no
    more, and never falls back to plaintext (the mock records no readable IRC line).
27. `testDestroyWithAttemptPending` -- destroy the client while the walk is in flight (mid-connect, mid-
    handshake, and mid-deadline-wait): no completion touches the freed object (the existing lifetime-token
    pattern, exercised for the new path).
28. `testStartReturnsBeforeAnyIo` -- `start()` returns without blocking; nothing has been resolved or
    connected until the io_context is run, which is the test that would fail if any part of the new path
    silently became synchronous (Section 4.10).
29. `testSystemCaCertificatesNonEmpty` -- `Platform::instance().system_ca_certificates()` returns a
    non-empty set on the platform under test (Linux: run through `X509_STORE_set_default_paths`; if the CI
    image has no bundle, the test `SKIP`s with the support library's skip mechanism rather than failing).
30. `testCertPinFromCertificate` -- `pin_from_certificate()` on a generated certificate agrees with an
    independently computed SHA-256 of the SPKI (computed in the test with `EVP_Digest`, not by calling the
    same helper).

Anti-tautology notes for the reviewer: tests 8, 13, 14, 19, 20 and 21 each fail if the corresponding check
is removed (verified by flipping the check during development); tests 3, 6, 12, 17, 23 and 24 exercise real
handshakes over loopback, not mocks of the TLS layer itself; tests 23 to 25 assert on which endpoint was
used, which no amount of mocking of the pin store can fake.

### 8.3 Cross-platform

- Linux: the whole suite runs locally and in CI.
- macOS: tests 29 and the `ca` tests exercise Security.framework anchors (with the scratch CA file added on
  top, so they do not depend on the runner's store contents). Tests 12 and 13 need `::1` and `127.0.0.1`,
  both of which macOS provides.
- Windows: tests 29 and the `ca` tests exercise the ROOT store; the harness must run with the MSYS2
  `libssl-3-x64.dll`/`libcrypto-3-x64.dll` on `PATH`. Tests 12 and 13 bind `::1` explicitly rather than
  relying on any loopback alias, which Windows does not have.
- Because the local environment is Linux only, macOS and Windows verification is prepared here (build rules
  and tests) and must be run by the maintainer through the CI action before the work is called done.

---

## 9. Difficulty estimate and task breakdown

Estimates are in focused developer-days for someone familiar with the codebase; the production-code figures
include the project's heavy comment style (roughly half the lines are comments). The **Scenarios** column
names the certificate-policy scenarios (Section 1) whose delivery requires the task: "1" is `noauth`, "2"
is `tofu`, "3" is `ca`. A task needed by an earlier scenario is also needed by the later ones, so the column
reads as "the first scenario that cannot be delivered without this".

| Task | Description | Scenarios | Depends | Days | Risk |
| --- | --- | --- | --- | --- | --- |
| T1 | `WriteQueue` -> `BasicWriteQueue<Stream>`, alias, instantiations | 1 | -- | 0.5 | low |
| T2 | `IrcStream`, `TcpIrcStream`, `IrcClient` transport seam | 1 | T1 | 1.5 | medium |
| T3 | `TlsIrcStream`: context, SNI, handshake, timeout, shutdown | 1 | T2 | 1.0 | medium |
| T4 | `CertPinCache` (per endpoint) and SPKI pinning | 2 | T3 | 1.5 | low |
| T5 | `system_ca_certificates()` for Linux | 3 | -- | 0.5 | low |
| T6 | Same for macOS (Security.framework, framework link) | 3 | T5 | 1.0 | **high** |
| T7 | Same for Windows (ROOT stores, crypt32 link) | 3 | T5 | 1.0 | **high** |
| T8 | Mode plumbing: config schema, validation, node/client call sites | 1, 2, 3 | T3 | 1.0 | low |
| T9 | Test support (certs, TLS mock, multi-endpoint mock) and the suite | 1, 2, 3 | T2, T4, T8 | 2.5 | medium |
| T10 | Build/CI plumbing, harness flags, docs, `BUILD=san` run | 1, 2, 3 | T2 | 0.5 | low |
| T11 | Endpoint walk, round-robin support and the per-attempt deadline | 2, 3 | T3, T4 | 1.0 | medium |
| T12 | DQ7 follow-up bug (plain-TCP connect timeout); filed as #4 | -- | -- | 0.0 | done |
| | **Total** | | | **12.0** | |

T2 carries the "all existing IRC tests must pass unchanged" requirement; T6 and T7 are **high** risk only
because neither can be compiled or run in the Linux development environment, so their first real feedback is
a CI run the maintainer triggers. T9's risk is test flakiness: TLS tests must wait on conditions rather than
fixed sleeps, as `test_irc_client.cpp` already does. T11's risk is the failure-attribution state machine
(report exactly once, never start a second handshake); its tests (23 to 25) drive it deterministically.

Rollups: scenario 1 alone is T1+T2+T3+T8+T10 plus ~1 day of tests, about **5.5 days**; adding scenario 2
(T4, T11, and ~1 day of tests) brings it to about **9 days**; all three, adding T5+T6+T7 and ~0.5 day of
tests, about **12 days**. T12 is already done (issue #4), so the remaining work is 12.0 days. Calendar time
is longer than the day count because the macOS and Windows tasks can only be validated by a CI run that the
maintainer triggers.

Milestone placement, matching `proposal.md` Part 10: T1+T2+T3+T8+T10 and the scenario-1 tests are
Milestone 5's "IRC Client: add basic TLS support (unauthenticated)". T5+T6+T7 (the OS trust store, scenario
3) and T11 (the endpoint walk, which `ca` needs for a pool) are Milestone 11's "IRC Client: add full
CA-verified TLS support, obtaining certificates from OS store". T4 (the `tofu` pin store) is in neither
milestone; it depends only on T3 and is small enough to land with either, and is best taken with M11 since
it reuses T11's endpoint walk.

Code volume: roughly 1150 lines of production code (of which about half are comments and documentation) and
roughly 1100 lines of tests and test support.

---

## 10. Decisions

Sections 1 to 9 above already reflect these. Each question is kept with the recommendation that was weighed,
followed by the decision.

DQ1. **macOS anchors.** Use `SecTrustCopyAnchorCertificates()` (which some sources report as deprecated), or
  read the Keychain with `SecItemCopyMatching` and filter for self-signed roots? Recommendation: accept the
  deprecation with a documenting pragma. **Decision:** Apple's documentation shows the method is not
  deprecated, so it is used directly, with no pragma
  (https://developer.apple.com/documentation/security/sectrustcopyanchorcertificates(_:)).

DQ2. **An unreadable trust store.** Fail startup, or fail each connection? Recommendation: fail each
  connection (log once, cache the failure); a broken store must not stop a node from using its other
  discovery paths. **Decision:** fail the connection only in `ca` mode, logged at error level; startup
  continues, because cached peers, DNS seeds or fallback seeds may still provide enough peers to connect to.

DQ3. **What `main` and `test` ship as.** They are `"tls": false` on port 6667 today. Recommendation: leave
  them `off` in this change and switch them to `ca` on 6697 as a separate operational decision.
  **Decision:** they will be switched to `"ca"` for the beta and production releases (Milestones 15 and 17);
  leave them as they are for now.

DQ4. **Boost version floor.** `host_name_verification` is Boost 1.73+. Recommendation: use it, with a
  comment naming the floor; fall back to `rfc2818_verification` only if some build turns out to be older.
  **Decision:** keep the Boost floor at 1.83; no fallback.

DQ5. **Pin key scope.** Should the key include the network name, so `main` and `test` pins are independent
  as the peer cache is? Recommendation: no; the server's `host:port` is already unambiguous. **Decision:**
  no, the network is not part of the pin.

DQ6. **Pin mismatch handling.** Retry forever at the maximum backoff, or stop trying that server until
  restarted? Recommendation: retry at the maximum backoff with an error logged each time. **Decision:**
  disconnect on a pin mismatch, log at error level, and back off; startup continues, as the peer cache, DNS
  and fallbacks are still expected to work.

DQ7. **Connect timeout for plain TCP.** Today only the OS timeout applies. Recommendation: out of scope for
  this change. **Decision:** out of scope here, but it should be addressed: filed as issue
  [#4](https://github.com/cruvolo/dqvn/issues/4) (task T12).

DQ8. **Should `noauth` be refused on `main` by policy?** Recommendation: warn once at startup rather than
  refuse. **Decision:** the user may have a good reason for their choice, so the configuration is honoured
  as written; no policy refusal.

DQ9. **Client certificates (mutual TLS).** Recommendation: out of scope. **Decision:** not in scope.

DQ10. **Trust-anchor caching.** Cache the OS anchors for the process lifetime, or re-read per connection?
  Recommendation: cache. **Decision:** no cache is needed: the client normally connects to IRC once and
  stays connected, so the store is read at most once per attempt.

Open questions raised by this revision (not yet decided):

OQ1. **Does a policy failure end the attempt, or just the endpoint?** Section 6.2 has the walk continue to
  the next endpoint after a pin mismatch or a bad certificate (availability for a partially broken pool,
  with an error log each time). The alternative is to fail the whole attempt on the first policy failure
  (a stronger signal, at the cost of discovery failing when one pool member is misconfigured). The current
  text implements "continue".

OQ2. **Should an endpoint that failed its pin check be avoided for the rest of the process run?** Today it
  is retried on the next reconnect (with backoff). A short-lived in-memory "bad endpoint" list would cut the
  repeated error lines without hiding the condition; noted as future work.

---

## 11. Security considerations and residual risk

What this change buys:

- With `ca` (or a pinned `tofu`), a network attacker can no longer inject discovery nicknames, so the node
  cache cannot be steered to attacker-chosen addresses by someone who can modify the IRC connection. This is
  the main reason to do the work at all.
- With any TLS mode, a passive observer no longer sees the node addresses and ports that the channel
  advertises. That is modest (they are public anyway) but nontrivial for topological privacy.

What it does not buy:

- `noauth` and a first-use `tofu` connection are both MITM-able; the difference is only that `tofu`
  detects a *later* substitution on an address it has already seen. Neither should be a default, and neither
  protects a first contact.
- `tofu` in a round-robin pool trusts each new address on first use (Section 6.4). An attacker who can
  influence DNS to add an address, and answer there, is trusted once and warned about in the log. `ca` mode
  has no such weakness; where the server has a CA-issued certificate, `ca` is the right choice for a pool.
- TLS protects the discovery channel, not the peer wire protocol. A node reached through a poisoned
  discovery entry is still just a node; the trust model in `proposal.md` Part 8 is what decides whether to
  believe it.
- Nothing here validates the *content* of a discovery nickname (that is `add_irc_peers()` and the node's own
  validation), and nothing here changes what a nickname can do to the peer cache.

Operational risks to document for operators:

- A pinned server whose key genuinely changed is refused until its pin is cleared; the error log line names
  the address, the pin file, and the entry to delete.
- The pin file is derived state, never edited by hand except to clear an entry; a corrupt file is ignored
  (with a warning) and re-pinned on first use, which is the least-surprising behaviour for a bootstrap path.

---

## 12. Verification checklist (definition of done)

1. `make clean && make -j16 && make test` passes on Linux, with the new suite included and
   `test_irc_client.cpp` and `test_write_queue.cpp` unchanged in behaviour.
2. `make BUILD=san -j16 && make BUILD=san test` passes for the new paths (a one-off run for the TLS code,
   not a per-task requirement).
3. No synchronous network operation exists on the IRC path: `grep` the new code for blocking calls (`connect(`,
   `read_some(`, `write(`, `handshake(`, `sleep_for`, `wait_for`, `future`) and confirm every hit is either a
   test or the deliberate local operations listed in Section 4.10. Test 28 covers the observable part.
4. Every libssl/libcrypto call added is checked, with failures handled as Section 4.11 requires: no ignored
   return values, no leaks on error paths, and `ERR_error_string()` detail in every logged failure (the
   table in Section 4.11 is the review checklist for the diff).
5. Manual check against a real TLS IRC server, for each of the three scenarios where the server permits it:

   ```sh
   LD_LIBRARY_PATH=lib/src/out/debug-linux ./lib/tests/out/debug-linux/irc-client-harness \
       --server irc.example.net --port 6697 --tls ca --channel '#dqvn-test' --debug
   ```

   and, for the fingerprint the `tofu` store records, cross-check with OpenSSL:

   ```sh
   openssl s_client -connect irc.example.net:6697 -servername irc.example.net </dev/null 2>/dev/null \
     | openssl x509 -noout -pubkey \
     | openssl pkey -pubin -outform der \
     | openssl dgst -sha256 -binary | openssl base64
   ```

   For a name with several addresses, repeat with `-connect <address>:6697`, and check that the pin file
   gains one entry per address.
6. A node running against the `dev` network (which is `"tls": "ca"`) registers on its discovery channel, and
   the log line shows the endpoint reached, the negotiated protocol and the cipher.
7. macOS and Windows builds and tests pass in CI (maintainer-run; the Windows job must be re-enabled for
   it).
8. No trailing whitespace, no CRLF, no em/en dashes in any new or edited file; line wrap at 115 columns.
9. `docs/todo.md`'s "ssl support for irc?" item is answered (checked off, with a pointer to this document),
   and `protocol.md`'s `irc` example carries the `tls` key.
10. The DQ7 follow-up bug is filed: [#4](https://github.com/cruvolo/dqvn/issues/4) (done).

---

## 13. References

- Boost.Asio SSL: `boost::asio::ssl::context`, `ssl::stream`,
  `ssl::host_name_verification` (`boost/asio/ssl/host_name_verification.hpp`, Boost 1.73+;
  `/usr/include/boost/asio/ssl/` here).
- OpenSSL: `SSL_CTX_set_default_verify_paths(3)`, `SSL_CTX_set_min_proto_version(3)`,
  `SSL_set_tlsext_host_name(3)`, `SSL_get1_peer_certificate(3)`, `SSL_get_verify_result(3)`,
  `X509_STORE_add_cert(3)`, `X509_STORE_get0_objects(3)`, `X509_check_host(3)`, `X509_check_ip_asc(3)`,
  `X509_VERIFY_PARAM_set1_host(3)`, `i2d_X509(3)`, `i2d_X509_PUBKEY(3)`, `X509_digest(3)`,
  `ERR_error_string_n(3)`.
- Apple: `SecTrustCopyAnchorCertificates` (Security.framework;
  https://developer.apple.com/documentation/security/sectrustcopyanchorcertificates(_:)),
  `SecCertificateCopyData`.
- Microsoft: `CertOpenStore`, `CertEnumCertificatesInStore`, `CertCloseStore` (wincrypt.h).
- RFC 2812 (IRC client protocol), RFC 8446 (TLS 1.3), RFC 6125 (certificate identity verification),
  RFC 7469 (public key pinning, for the SPKI-pin concept).
- Project: `proposal.md` Part 3 ("IRC network"), `protocol.md` (`networkParams.irc`),
  `lib/include/Platform.h`, `lib/tests/support/test_support.h`, `docs/windows-tests-porting.md`.
