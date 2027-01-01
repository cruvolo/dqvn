// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Bounded HTTPS GET client (gh issue #139, DQ39).
//
// The client performs a single HTTPS GET with mandatory TLS certificate and
// hostname verification, verified against the platform trust store plus an
// optional PEM CA bundle.  No verification-disabling mode exists and there is
// no fallback (such as tqsl's VerifyCA behavior): a failed verification fails
// the request.  Every network operation is bounded by connect, read and total
// deadlines, the response header and body sizes are capped, redirects are never
// followed, and only 2xx responses are returned.
//
// URL parsing is deliberately strict: only absolute https:// URLs with a DNS
// name or IP literal host, an optional 1-65535 port, and an origin-form path
// (plus optional query) are accepted.  Userinfo (user:password@), fragments,
// control characters and malformed percent escapes are rejected.  The client
// sends a fixed set of headers (Host, User-Agent, Accept, Connection) and has
// no credential or secret parameters.
//
// All settings are per-request options with defaults (HttpRequestOptions), not
// configuration file values: each call site supplies only what differs.

#ifndef DQVN_HTTPCLIENT_H
#define DQVN_HTTPCLIENT_H

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dqvn
{
    // A parsed HTTPS URL.  `host` is an unbracketed DNS name (lowercased),
    // IPv4 literal, or IPv6 literal; `target` is the origin-form request
    // target sent in the request line ("/path?query").  Build one with
    // parse_https_url().
    struct HttpUrl
    {
        std::string host;
        uint16_t port = 443;
        std::string target = "/";
        bool host_is_ip = false;
        bool host_is_ipv6 = false;

        // The Host request header value: bracketed IPv6, with the port added
        // only when it is not 443.
        std::string host_header() const;
    };

    // Strictly parse an absolute https:// URL.  Accepts only:
    //   - scheme "https" (case-insensitive);
    //   - a non-empty authority with a valid DNS hostname, IPv4 literal, or
    //     bracketed IPv6 literal;
    //   - an optional numeric port 1-65535 (default 443);
    //   - an optional path/query beginning with '/' (default "/").
    // Rejects empty input, lengths over 8192 bytes, any other scheme (including
    // http), userinfo ("@"), fragments ("#"), control characters, non-ASCII
    // bytes, backslashes, malformed percent escapes, malformed hostnames and
    // malformed ports.  Throws std::invalid_argument describing the problem.
    HttpUrl parse_https_url(const std::string& url);

    // Why an HTTPS request failed.  Runtime/tls/http failures are reported as
    // HttpError carrying one of these values; malformed URLs and invalid
    // HttpRequestOptions throw std::invalid_argument directly.
    enum class HttpErrorKind
    {
        invalid_url,               // URL parsing failed (dispatcher result only)
        invalid_options,           // invalid request options (dispatcher result only)
        ca_store,                  // trust store could not be loaded/configured
        resolve_failure,           // host name could not be resolved
        connect_failure,           // TCP connection failed
        tls_handshake_failure,     // TLS handshake failed (protocol/cipher/peer)
        tls_certificate_rejected,  // certificate chain, validity or host rejected
        timeout,                   // connect, read or total deadline expired
        transport_failure,         // socket I/O failed after the connection
        header_too_large,          // response header exceeded max_header_bytes
        body_too_large,            // response body exceeded max_body_bytes
        malformed_response,        // invalid or truncated HTTP response
        http_status,               // non-2xx status (including redirects)
        internal_error             // unexpected library failure
    };

    class HttpError : public std::runtime_error
    {
    public:
        HttpError(HttpErrorKind kind, const std::string& message);

        HttpErrorKind kind() const noexcept;

    private:
        HttpErrorKind kind_;
    };

    // A complete HTTP response.  `headers` retains every field in wire order
    // (duplicates included); header() returns the first matching field name
    // case-insensitively.  Only statuses 200-299 are returned as responses.
    struct HttpResponse
    {
        int status = 0;
        std::string reason;
        std::vector<std::pair<std::string, std::string>> headers;
        std::string body;

        std::optional<std::string> header(const std::string& name) const;
    };

    // Per-request options.  Every field has a default, so a call that needs the
    // standard limits and timeouts passes none.  An empty ca_bundle_path uses
    // only the platform trust store; a non-empty path names a PEM bundle loaded
    // in addition to it.  An empty user_agent selects default_http_user_agent().
    struct HttpRequestOptions
    {
        std::chrono::milliseconds connect_timeout{10000}; // DNS + TCP + TLS
        std::chrono::milliseconds read_timeout{10000};    // per read/write
        std::chrono::milliseconds total_timeout{30000};   // whole request
        std::size_t max_header_bytes = 65536;
        std::size_t max_body_bytes = 4 * 1024 * 1024;
        std::string ca_bundle_path;
        std::string user_agent;
    };

    // Validate request options.  Throws std::invalid_argument if a timeout is
    // not positive, a byte limit is zero, the header limit exceeds the HTTP
    // parser's 32-bit field, the CA bundle path contains NUL, or the User-Agent
    // contains anything other than printable ASCII.
    void validate_http_request_options(const HttpRequestOptions& options);

    // The built-in User-Agent sent when HttpRequestOptions::user_agent is
    // empty: "dqvn-http/<library version>".
    std::string default_http_user_agent();

    // Injectable transport seam.  get() performs one GET against an
    // already-parsed URL and either returns a 2xx response or throws HttpError.
    // Implementations used by HttpDispatcher must be safe for concurrent calls.
    class HttpTransport
    {
    public:
        virtual ~HttpTransport() = default;
        virtual HttpResponse get(const HttpUrl& url,
                                 const HttpRequestOptions& options) = 0;
    };

    // The real transport: Boost.Beast HTTP over Boost.Asio TLS over OpenSSL.
    class HttpsTransport : public HttpTransport
    {
    public:
        HttpResponse get(const HttpUrl& url,
                         const HttpRequestOptions& options) override;
    };

    // Performs HTTPS GETs through a transport (the real one by default).  get()
    // blocks for the duration of the request and is safe to call from a worker
    // thread; it must not be called on a protocol io_context thread.  Use
    // HttpDispatcher to run lookups off such a thread.  Options are supplied per
    // call, so different call sites can use different timeouts and limits.
    class HttpClient
    {
    public:
        explicit HttpClient(std::shared_ptr<HttpTransport> transport = nullptr);

        // Parse `url` and perform the GET with `options`.  Throws
        // std::invalid_argument for an invalid URL or invalid options, and
        // HttpError for any request failure.
        HttpResponse get(const std::string& url,
                         const HttpRequestOptions& options = HttpRequestOptions{}) const;

    private:
        std::shared_ptr<HttpTransport> transport_;
    };

    // Convenience one-shot GET using the real HTTPS transport.
    HttpResponse https_get(const std::string& url,
                           const HttpRequestOptions& options = HttpRequestOptions{});

    // Result of one asynchronous lookup submitted to HttpDispatcher.  On
    // success ok is true and response holds the 2xx response; on failure ok is
    // false, error_kind/error_message describe the typed failure, and response
    // is empty.
    struct HttpDispatchResult
    {
        bool ok = false;
        HttpResponse response;
        HttpErrorKind error_kind = HttpErrorKind::internal_error;
        std::string error_message;
    };

    // Bounded worker pool for HTTPS lookups.  A node's protocol thread must not
    // block on network lookups, so it submits URLs here and receives results on
    // a dispatcher thread.  At most max_workers requests run concurrently and
    // at most max_pending wait in the queue; submit() returns false when the
    // queue is full or the dispatcher is shutting down, without invoking the
    // callback.  Each submit() carries its own per-request options.  Callbacks
    // run on worker threads and must not throw; exceptions are caught and
    // logged.
    //
    // shutdown() stops accepting work, discards queued requests (their
    // callbacks are not invoked), and waits for in-flight requests to finish.
    // The destructor calls shutdown(); do not destroy the dispatcher from
    // inside a callback.
    class HttpDispatcher
    {
    public:
        using Callback = std::function<void(HttpDispatchResult)>;

        HttpDispatcher(std::size_t max_workers,
                       std::size_t max_pending,
                       std::shared_ptr<HttpTransport> transport = nullptr);
        ~HttpDispatcher();

        HttpDispatcher(const HttpDispatcher&) = delete;
        HttpDispatcher& operator=(const HttpDispatcher&) = delete;

        // Queue `url` and invoke on_done exactly once with its outcome, unless
        // the request is discarded by shutdown() before a worker starts it.
        // Returns false when the queue is full or shutting down.  Throws
        // std::invalid_argument if on_done is empty or options are invalid.
        bool submit(const std::string& url,
                    Callback on_done,
                    const HttpRequestOptions& options = HttpRequestOptions{});

        // Requests currently waiting in the queue (not those in flight).
        std::size_t pending() const;

        // Stop accepting work, discard queued requests and join workers.
        void shutdown();

    private:
        struct Impl;
        std::unique_ptr<Impl> impl_;
    };
}

#endif
