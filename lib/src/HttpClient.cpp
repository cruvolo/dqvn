// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "HttpClient.h"

#include "Log.h"
#include "Platform.h"
#include "Util.h"
#include "crypto/X509Certificate.h"
#include "libdqvn_version.h"

#include <boost/asio/error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/ssl/error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl.hpp>
#include <boost/system/error_code.hpp>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
namespace ssl = boost::asio::ssl;
using tcp = boost::asio::ip::tcp;
using boost::system::error_code;

namespace dqvn
{
    namespace
    {
        // Maximum accepted URL length.  Long URLs are not needed for the
        // service endpoints this client serves and bounding the input keeps
        // parsing and logging cheap.
        constexpr std::size_t kMaxUrlBytes = 8192;

        // Maximum request target length.
        constexpr std::size_t kMaxTargetBytes = 8192;

        // Maximum certificate chain depth accepted during verification.  A
        // LoTW or public TLS chain is far shorter; the bound keeps a malicious
        // peer from forcing a deep path search.
        constexpr int kMaxVerifyDepth = 10;

        // Maximum number of response header fields accepted.  The header byte
        // limit already bounds the wire bytes; this additionally bounds the
        // vector of copied fields.
        constexpr std::size_t kMaxResponseHeaderFields = 1024;

        // Rendering of the OpenSSL error stack.  Call immediately after the
        // failing libcrypto/libssl call, before another OpenSSL call can alter
        // the stack.  The stack is drained as it is read.
        std::string
        openssl_error_detail()
        {
            std::string detail;
            unsigned long err = 0;
            while ((err = ERR_get_error()) != 0) {
                char buffer[256];
                ERR_error_string_n(err, buffer, sizeof(buffer));
                if (!detail.empty())
                    detail += "; ";
                detail += buffer;
            }
            return detail;
        }

        std::string
        with_openssl_detail(const std::string& what)
        {
            const std::string detail = openssl_error_detail();
            if (detail.empty())
                return what;
            return what + ": " + detail;
        }

        bool
        is_ascii_alpha(unsigned char c)
        {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        }

        bool
        is_ascii_digit(unsigned char c)
        {
            return c >= '0' && c <= '9';
        }

        bool
        is_ascii_alnum(unsigned char c)
        {
            return is_ascii_alpha(c) || is_ascii_digit(c);
        }

        bool
        is_hex_digit(unsigned char c)
        {
            return is_ascii_digit(c) || (c >= 'a' && c <= 'f')
                || (c >= 'A' && c <= 'F');
        }

        char
        ascii_lower(char c)
        {
            if (c >= 'A' && c <= 'Z')
                return static_cast<char>(c - 'A' + 'a');
            return c;
        }

        std::string
        ascii_lower_string(const std::string& text)
        {
            std::string result = text;
            for (char& c : result)
                c = ascii_lower(c);
            return result;
        }

        bool
        ascii_iequals(const std::string& a, const std::string& b)
        {
            if (a.size() != b.size())
                return false;
            for (std::size_t i = 0; i < a.size(); ++i) {
                if (ascii_lower(a[i]) != ascii_lower(b[i]))
                    return false;
            }
            return true;
        }

        template <typename View>
        std::string
        copy_view(View view)
        {
            if (view.size() == 0)
                return std::string();
            return std::string(view.data(), view.size());
        }

        void
        validate_dns_hostname(const std::string& host)
        {
            if (host.empty() || host.size() > 253) {
                throw std::invalid_argument(
                    "HTTPS URL host must be 1-253 characters");
            }
            if (host.front() == '.' || host.back() == '.') {
                throw std::invalid_argument(
                    "HTTPS URL host has an empty DNS label");
            }
            std::size_t label_length = 0;
            for (std::size_t i = 0; i < host.size(); ++i) {
                const unsigned char c = static_cast<unsigned char>(host[i]);
                if (c == '.') {
                    if (label_length == 0 || label_length > 63) {
                        throw std::invalid_argument(
                            "HTTPS URL host has an invalid DNS label");
                    }
                    if (host[i - 1] == '-') {
                        throw std::invalid_argument(
                            "HTTPS URL host has a DNS label ending in '-'");
                    }
                    label_length = 0;
                    continue;
                }
                if (!is_ascii_alnum(c) && c != '-') {
                    throw std::invalid_argument(
                        "HTTPS URL host contains an invalid character");
                }
                if (label_length == 0 && c == '-') {
                    throw std::invalid_argument(
                        "HTTPS URL host has a DNS label starting with '-'");
                }
                ++label_length;
                if (label_length > 63) {
                    throw std::invalid_argument(
                        "HTTPS URL host has a DNS label longer than 63 characters");
                }
            }
            if (label_length == 0 || host.back() == '-') {
                throw std::invalid_argument(
                    "HTTPS URL host has an invalid DNS label");
            }
        }

        bool
        is_uri_path_char(unsigned char c)
        {
            return is_ascii_alnum(c) || c == '-' || c == '.' || c == '_'
                || c == '~' || c == '!' || c == '$' || c == '&' || c == '\''
                || c == '(' || c == ')' || c == '*' || c == '+' || c == ','
                || c == ';' || c == '=' || c == ':' || c == '@' || c == '/'
                || c == '?';
        }

        void
        validate_request_target(const std::string& target)
        {
            if (target.empty() || target[0] != '/') {
                throw std::invalid_argument(
                    "HTTPS URL path must begin with '/'");
            }
            if (target.size() > kMaxTargetBytes) {
                throw std::invalid_argument(
                    "HTTPS URL path is longer than "
                    + std::to_string(kMaxTargetBytes) + " bytes");
            }
            for (std::size_t i = 0; i < target.size(); ++i) {
                const unsigned char c = static_cast<unsigned char>(target[i]);
                if (c == '%') {
                    if (i + 2 >= target.size()
                        || !is_hex_digit(static_cast<unsigned char>(target[i + 1]))
                        || !is_hex_digit(static_cast<unsigned char>(target[i + 2]))) {
                        throw std::invalid_argument(
                            "HTTPS URL path contains a malformed percent escape");
                    }
                    i += 2;
                    continue;
                }
                if (!is_uri_path_char(c)) {
                    throw std::invalid_argument(
                        "HTTPS URL path contains a forbidden or non-ASCII character");
                }
            }
        }

        uint16_t
        parse_port(const std::string& text)
        {
            if (text.empty() || text.size() > 5) {
                throw std::invalid_argument(
                    "HTTPS URL port must be 1-65535");
            }
            uint32_t value = 0;
            for (char c : text) {
                if (!is_ascii_digit(static_cast<unsigned char>(c))) {
                    throw std::invalid_argument(
                        "HTTPS URL port must contain only digits");
                }
                value = value * 10 + static_cast<uint32_t>(c - '0');
                if (value > 65535) {
                    throw std::invalid_argument(
                        "HTTPS URL port must be 1-65535");
                }
            }
            if (value == 0) {
                throw std::invalid_argument(
                    "HTTPS URL port must be 1-65535");
            }
            return static_cast<uint16_t>(value);
        }

        // Re-validate an HttpUrl before it reaches the transport.  Normally
        // parse_https_url() has already normalized it; this covers callers
        // that construct an HttpUrl directly or use a custom transport.
        void
        validate_http_url(const HttpUrl& url)
        {
            if (url.port == 0) {
                throw std::invalid_argument(
                    "HTTPS URL port must be 1-65535");
            }
            if (url.host.empty() || url.host.size() > 253) {
                throw std::invalid_argument(
                    "HTTPS URL host must be 1-253 characters");
            }
            for (unsigned char c : url.host) {
                if (c <= 0x20 || c >= 0x7f) {
                    throw std::invalid_argument(
                        "HTTPS URL host contains an invalid character");
                }
            }
            if (url.host_is_ip) {
                error_code ec;
                const net::ip::address address =
                    net::ip::make_address(url.host, ec);
                if (ec) {
                    throw std::invalid_argument(
                        "HTTPS URL host is not a valid IP address");
                }
                if (address.is_v6() != url.host_is_ipv6) {
                    throw std::invalid_argument(
                        "HTTPS URL host address family does not match host_is_ipv6");
                }
            } else {
                validate_dns_hostname(url.host);
            }
            validate_request_target(url.target);
        }

        std::string
        certificate_error_text(long verify_result)
        {
            const char* const text = X509_verify_cert_error_string(verify_result);
            if (text == nullptr)
                return "unknown certificate verification error";
            return sanitize_log_text(text, 256);
        }

        bool
        is_timeout_error(const error_code& ec)
        {
            if (ec == beast::error::timeout)
                return true;
            return ec == net::error::timed_out;
        }

        bool
        is_http_error(const error_code& ec)
        {
            const char* const name = ec.category().name();
            return name != nullptr && std::strcmp(name, "beast.http") == 0;
        }

        bool
        is_ssl_error(const error_code& ec)
        {
            return ec.category() == boost::asio::error::get_ssl_category()
                || ec.category() == ssl::error::get_stream_category();
        }

        // Add one DER certificate to a verification store.  When
        // `skip_malformed` is true (used for OS-provided anchors) an
        // unparseable entry is skipped and reported false; a configured CA
        // bundle is strict and fails the configuration.  Returns true when the
        // certificate is present in the store (including an already-present
        // duplicate).
        bool
        add_der_certificate(X509_STORE* store,
                            const std::vector<uint8_t>& der,
                            const std::string& source,
                            bool skip_malformed)
        {
            if (der.empty()) {
                if (skip_malformed)
                    return false;
                throw HttpError(HttpErrorKind::ca_store,
                                "HTTPS: " + source + " contains an empty certificate");
            }
            if (der.size() > static_cast<std::size_t>(std::numeric_limits<long>::max())) {
                if (skip_malformed)
                    return false;
                throw HttpError(HttpErrorKind::ca_store,
                                "HTTPS: " + source + " certificate is too large");
            }
            const unsigned char* cursor = der.data();
            const unsigned char* const end = der.data() + der.size();
            X509* const cert =
                d2i_X509(nullptr, &cursor, static_cast<long>(der.size()));
            if (cert == nullptr) {
                const std::string detail = openssl_error_detail();
                if (skip_malformed) {
                    Log::debug() << "HTTPS: skipping unparseable system CA anchor ("
                                 << detail << ")";
                    return false;
                }
                throw HttpError(
                    HttpErrorKind::ca_store,
                    "HTTPS: cannot parse " + source + " certificate"
                        + (detail.empty() ? std::string() : ": " + detail));
            }
            if (cursor != end) {
                X509_free(cert);
                if (skip_malformed)
                    return false;
                throw HttpError(HttpErrorKind::ca_store,
                                "HTTPS: " + source + " certificate has trailing data");
            }
            ERR_clear_error();
            if (X509_STORE_add_cert(store, cert) != 1) {
                const unsigned long err = ERR_peek_last_error();
                const int reason = static_cast<int>(ERR_GET_REASON(err));
                const int library = static_cast<int>(ERR_GET_LIB(err));
                const bool duplicate =
                    library == ERR_LIB_X509
                    && reason == X509_R_CERT_ALREADY_IN_HASH_TABLE;
                ERR_clear_error();
                X509_free(cert);
                if (duplicate)
                    return true;
                if (skip_malformed) {
                    Log::debug() << "HTTPS: skipping system CA anchor rejected by "
                                 << "the trust store";
                    return false;
                }
                throw HttpError(HttpErrorKind::ca_store,
                                "HTTPS: cannot add " + source
                                    + " certificate to trust store");
            }
            X509_free(cert);
            return true;
        }

        void
        configure_tls_context(ssl::context& context,
                              const HttpRequestOptions& options)
        {
            SSL_CTX* const native = context.native_handle();
            if (native == nullptr) {
                throw HttpError(HttpErrorKind::internal_error,
                                "HTTPS: TLS context has no native handle");
            }
            ERR_clear_error();
            if (SSL_CTX_set_min_proto_version(native, TLS1_2_VERSION) != 1) {
                throw HttpError(HttpErrorKind::internal_error,
                                with_openssl_detail(
                                    "HTTPS: cannot set minimum TLS version"));
            }
            const uint64_t tls_options =
                static_cast<uint64_t>(SSL_OP_NO_COMPRESSION)
                | static_cast<uint64_t>(SSL_OP_NO_RENEGOTIATION);
            const uint64_t set_options =
                SSL_CTX_set_options(native, tls_options);
            if ((set_options & tls_options) != tls_options) {
                throw HttpError(
                    HttpErrorKind::internal_error,
                    "HTTPS: cannot disable TLS compression or renegotiation");
            }

            error_code ec;
            context.set_verify_mode(ssl::verify_peer, ec);
            if (ec) {
                throw HttpError(
                    HttpErrorKind::internal_error,
                    "HTTPS: cannot require peer certificate verification: "
                        + ec.message());
            }
            context.set_verify_depth(kMaxVerifyDepth, ec);
            if (ec) {
                throw HttpError(HttpErrorKind::internal_error,
                                "HTTPS: cannot set certificate chain depth: "
                                    + ec.message());
            }

            X509_STORE* const store = SSL_CTX_get_cert_store(native);
            if (store == nullptr) {
                throw HttpError(HttpErrorKind::ca_store,
                                "HTTPS: TLS context has no certificate store");
            }

            // The platform trust store is the primary source.  On Linux it is
            // OpenSSL's default verify paths (honouring SSL_CERT_FILE and
            // SSL_CERT_DIR); on macOS and Windows it is the OS system store.
            // A read failure is fatal: never fall back to disabling
            // verification or to a different trust source.
            std::size_t trusted_count = 0;
            try {
                const std::vector<std::vector<uint8_t>> anchors =
                    Platform::instance().system_ca_certificates();
                for (const std::vector<uint8_t>& der : anchors) {
                    if (add_der_certificate(store, der, "system CA anchor", true))
                        ++trusted_count;
                }
            } catch (const std::exception& e) {
                throw HttpError(
                    HttpErrorKind::ca_store,
                    std::string("HTTPS: cannot read the system CA trust store: ")
                        + e.what());
            }

            if (!options.ca_bundle_path.empty()) {
                std::vector<crypto::X509Certificate> bundle;
                try {
                    bundle = crypto::X509Certificate::load_pem_bundle_file(
                        options.ca_bundle_path,
                        crypto::X509Certificate::kMaxPemBytes);
                } catch (const std::exception& e) {
                    throw HttpError(
                        HttpErrorKind::ca_store,
                        "HTTPS: cannot load CA bundle \""
                            + options.ca_bundle_path + "\": " + e.what());
                }
                for (const crypto::X509Certificate& cert : bundle) {
                    if (add_der_certificate(store, cert.der(), "CA bundle", false))
                        ++trusted_count;
                }
            }

            if (trusted_count == 0) {
                throw HttpError(
                    HttpErrorKind::ca_store,
                    "HTTPS: no trusted CA certificates are configured "
                    "(the platform trust store is empty and no ca_bundle_path was supplied)");
            }
        }

        // -----------------------------------------------------------------
        // Process-lifetime Asio contexts for the synchronous HTTPS transport.
        //
        // Each HttpsGetOperation needs an io_context that carries timers (the
        // DNS/connect deadline and the beast read/write deadlines).  On
        // Windows an IOCP io_context starts a background timer thread when its
        // first timer is constructed, and destroying such a context can leave
        // that thread running against the freed context (upstream asio issue
        // #1477; see docs/windows-tests-porting.md, "Destroying a
        // timer-bearing io_context on Windows").  The transport therefore
        // leases its contexts from a pool that is never destroyed, the same
        // way the node keeps one long-lived context for the life of the
        // process.  A context is leased to one request at a time, so restart()
        // and run() are never used concurrently on one context.  The pool
        // grows to the peak number of concurrent requests and then reuses
        // those contexts.
        // -----------------------------------------------------------------

        class HttpIoContextPool
        {
        public:
            static net::io_context& acquire()
            {
                HttpIoContextPool& pool = instance();
                {
                    std::lock_guard<std::mutex> lock(pool.mutex_);
                    if (!pool.idle_.empty()) {
                        net::io_context* const context = pool.idle_.back();
                        pool.idle_.pop_back();
                        // The previous request's run() returned after the
                        // work count reached zero, which stops the context;
                        // restart() makes it runnable again.
                        context->restart();
                        return *context;
                    }
                }
                // Allocated on first use by a concurrent request and kept for
                // the life of the process; the pool holds the pointer so the
                // context stays reachable (never reported as a leak).
                net::io_context* const context = new net::io_context();
                std::lock_guard<std::mutex> lock(pool.mutex_);
                pool.contexts_.push_back(context);
                return *context;
            }

            static void release(net::io_context& context)
            {
                HttpIoContextPool& pool = instance();
                std::lock_guard<std::mutex> lock(pool.mutex_);
                pool.idle_.push_back(&context);
            }

        private:
            static HttpIoContextPool& instance()
            {
                // Deliberately leaked: the contexts it holds must outlive
                // static destruction, and the pool stays a global root so
                // the pooled contexts stay reachable.
                static HttpIoContextPool* const pool = new HttpIoContextPool();
                return *pool;
            }

            std::mutex mutex_;
            std::vector<net::io_context*> contexts_;
            std::vector<net::io_context*> idle_;
        };

        // Holds a leased context for the duration of one request.
        class HttpIoContextLease
        {
        public:
            HttpIoContextLease()
                : context_(&HttpIoContextPool::acquire())
            {
            }

            ~HttpIoContextLease()
            {
                HttpIoContextPool::release(*context_);
            }

            HttpIoContextLease(const HttpIoContextLease&) = delete;
            HttpIoContextLease& operator=(const HttpIoContextLease&) = delete;

            net::io_context& get() const { return *context_; }

        private:
            net::io_context* context_;
        };

        // -----------------------------------------------------------------
        // One HTTPS GET performed asynchronously on a leased io_context and
        // driven to completion by run().
        // -----------------------------------------------------------------

        class HttpsGetOperation
            : public std::enable_shared_from_this<HttpsGetOperation>
        {
        public:
            HttpsGetOperation(net::io_context& io,
                              ssl::context& context,
                              HttpUrl url,
                              HttpRequestOptions options,
                              std::string user_agent)
                : io_(io)
                , url_(std::move(url))
                , options_(std::move(options))
                , user_agent_(std::move(user_agent))
                , resolver_(io)
                , stream_(io, context)
                , resolve_timer_(io)
            {
                total_deadline_ = clock::now() + options_.total_timeout;
                connect_deadline_ = clock::now() + options_.connect_timeout;

                request_.method(http::verb::get);
                request_.target(url_.target);
                request_.version(11);
                request_.set(http::field::host, url_.host_header());
                request_.set(http::field::user_agent, user_agent_);
                request_.set(http::field::accept, "*/*");
                request_.set(http::field::connection, "close");
                request_.keep_alive(false);

                parser_.header_limit(
                    static_cast<std::uint32_t>(options_.max_header_bytes));
                parser_.body_limit(
                    static_cast<std::uint64_t>(options_.max_body_bytes));
            }

            HttpResponse run()
            {
                start();
                static_cast<void>(io_.run());
                if (!done_) {
                    throw HttpError(HttpErrorKind::internal_error,
                                    "HTTPS: request did not complete");
                }
                if (failed_)
                    throw HttpError(error_kind_, error_message_);
                return std::move(response_);
            }

        private:
            using clock = std::chrono::steady_clock;

            void start()
            {
                configure_stream();
                if (!arm_resolve_timeout())
                    return;
                std::shared_ptr<HttpsGetOperation> self = shared_from_this();
                resolver_.async_resolve(
                    url_.host,
                    std::to_string(url_.port),
                    [self](const error_code& ec,
                           tcp::resolver::results_type results) {
                        self->on_resolve(ec, std::move(results));
                    });
            }

            void configure_stream()
            {
                SSL* const ssl = stream_.native_handle();
                if (ssl == nullptr) {
                    throw HttpError(HttpErrorKind::internal_error,
                                    "HTTPS: SSL stream has no native handle");
                }
                ERR_clear_error();
                X509_VERIFY_PARAM* const param = SSL_get0_param(ssl);
                if (param == nullptr) {
                    throw HttpError(HttpErrorKind::internal_error,
                                    "HTTPS: SSL stream has no verify parameters");
                }
                if (url_.host_is_ip) {
                    if (X509_VERIFY_PARAM_set1_ip_asc(param, url_.host.c_str())
                        != 1) {
                        throw HttpError(
                            HttpErrorKind::internal_error,
                            with_openssl_detail(
                                "HTTPS: cannot configure IP address verification"));
                    }
                } else {
                    // Send SNI for a DNS name and require the certificate to
                    // match it.  Partial wildcards (such as *.com) are refused.
                    if (SSL_set_tlsext_host_name(ssl, url_.host.c_str()) != 1) {
                        throw HttpError(
                            HttpErrorKind::internal_error,
                            with_openssl_detail(
                                "HTTPS: cannot set TLS SNI host name"));
                    }
                    X509_VERIFY_PARAM_set_hostflags(
                        param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
                    if (X509_VERIFY_PARAM_set1_host(
                            param, url_.host.c_str(), 0) != 1) {
                        throw HttpError(
                            HttpErrorKind::internal_error,
                            with_openssl_detail(
                                "HTTPS: cannot configure TLS host name verification"));
                    }
                }
            }

            std::chrono::milliseconds
            bounded_timeout(clock::duration total_remaining,
                            clock::duration phase_remaining,
                            std::chrono::milliseconds requested) const
            {
                const auto total_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        total_remaining);
                const auto phase_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        phase_remaining);
                auto bound = std::min(requested, std::min(total_ms, phase_ms));
                if (bound <= std::chrono::milliseconds(0))
                    bound = std::chrono::milliseconds(1);
                return bound;
            }

            bool arm_stream_timeout(clock::time_point phase_deadline,
                                    const char* phase)
            {
                const clock::time_point now = clock::now();
                const clock::duration total_remaining =
                    total_deadline_ - now;
                const clock::duration phase_remaining =
                    phase_deadline - now;
                if (total_remaining <= clock::duration::zero()
                    || phase_remaining <= clock::duration::zero()) {
                    fail(HttpErrorKind::timeout,
                         std::string("HTTPS: deadline expired during ") + phase);
                    return false;
                }
                stream_.next_layer().expires_after(
                    bounded_timeout(total_remaining,
                                    phase_remaining,
                                    options_.connect_timeout));
                return true;
            }

            bool arm_io_timeout(const char* phase)
            {
                const clock::time_point now = clock::now();
                const clock::duration total_remaining =
                    total_deadline_ - now;
                if (total_remaining <= clock::duration::zero()) {
                    fail(HttpErrorKind::timeout,
                         std::string("HTTPS: deadline expired during ") + phase);
                    return false;
                }
                stream_.next_layer().expires_after(
                    bounded_timeout(total_remaining,
                                    total_remaining,
                                    options_.read_timeout));
                return true;
            }

            bool arm_resolve_timeout()
            {
                const clock::time_point now = clock::now();
                const clock::duration total_remaining =
                    total_deadline_ - now;
                const clock::duration connect_remaining =
                    connect_deadline_ - now;
                if (total_remaining <= clock::duration::zero()
                    || connect_remaining <= clock::duration::zero()) {
                    fail(HttpErrorKind::timeout,
                         "HTTPS: deadline expired before DNS resolution");
                    return false;
                }
                resolve_timer_.expires_after(
                    bounded_timeout(total_remaining,
                                    connect_remaining,
                                    options_.connect_timeout));
                std::shared_ptr<HttpsGetOperation> self = shared_from_this();
                resolve_timer_.async_wait(
                    [self](const error_code& ec) {
                        if (ec || self->done_)
                            return;
                        self->resolve_timed_out_ = true;
                        self->resolver_.cancel();
                    });
                return true;
            }

            void on_resolve(const error_code& ec,
                            tcp::resolver::results_type results)
            {
                static_cast<void>(resolve_timer_.cancel());
                if (done_)
                    return;
                if (resolve_timed_out_ || is_timeout_error(ec)
                    || ec == net::error::operation_aborted) {
                    fail(HttpErrorKind::timeout,
                         "HTTPS: DNS resolution for " + url_.host
                             + " timed out");
                    return;
                }
                if (ec) {
                    fail(HttpErrorKind::resolve_failure,
                         "HTTPS: cannot resolve " + url_.host + ": "
                             + ec.message());
                    return;
                }
                if (results.empty()) {
                    fail(HttpErrorKind::resolve_failure,
                         "HTTPS: resolution of " + url_.host
                             + " returned no addresses");
                    return;
                }
                endpoints_ = std::move(results);
                do_connect();
            }

            void do_connect()
            {
                if (!arm_stream_timeout(connect_deadline_, "connect"))
                    return;
                std::shared_ptr<HttpsGetOperation> self = shared_from_this();
                stream_.next_layer().async_connect(
                    endpoints_,
                    [self](const error_code& ec, const tcp::endpoint&) {
                        self->on_connect(ec);
                    });
            }

            void on_connect(const error_code& ec)
            {
                if (done_)
                    return;
                if (ec) {
                    const std::string where =
                        format_address_port(url_.host, url_.port);
                    if (is_timeout_error(ec)) {
                        fail(HttpErrorKind::timeout,
                             "HTTPS: TCP connect to " + where + " timed out");
                        return;
                    }
                    fail(HttpErrorKind::connect_failure,
                         "HTTPS: cannot connect to " + where + ": "
                             + ec.message());
                    return;
                }
                do_handshake();
            }

            void do_handshake()
            {
                if (!arm_stream_timeout(connect_deadline_, "TLS handshake"))
                    return;
                std::shared_ptr<HttpsGetOperation> self = shared_from_this();
                stream_.async_handshake(
                    ssl::stream_base::client,
                    [self](const error_code& ec) {
                        self->on_handshake(ec);
                    });
            }

            void on_handshake(const error_code& ec)
            {
                if (done_)
                    return;
                if (ec) {
                    // Capture the OpenSSL stack before any other OpenSSL call
                    // can change it.
                    const std::string detail = openssl_error_detail();
                    SSL* const ssl = stream_.native_handle();
                    const long verify = ssl != nullptr
                        ? SSL_get_verify_result(ssl)
                        : X509_V_ERR_UNSPECIFIED;
                    if (is_timeout_error(ec)) {
                        fail(HttpErrorKind::timeout,
                             "HTTPS: TLS handshake timed out");
                        return;
                    }
                    if (verify != X509_V_OK) {
                        std::string message =
                            "HTTPS: TLS certificate verification failed: "
                            + certificate_error_text(verify);
                        if (!detail.empty())
                            message += ": " + detail;
                        message += " (" + ec.message() + ")";
                        fail(HttpErrorKind::tls_certificate_rejected, message);
                        return;
                    }
                    std::string message =
                        "HTTPS: TLS handshake failed: " + ec.message();
                    if (!detail.empty())
                        message += ": " + detail;
                    fail(HttpErrorKind::tls_handshake_failure, message);
                    return;
                }

                SSL* const ssl = stream_.native_handle();
                if (ssl == nullptr) {
                    fail(HttpErrorKind::internal_error,
                         "HTTPS: SSL stream has no native handle after handshake");
                    return;
                }
                const long verify = SSL_get_verify_result(ssl);
                if (verify != X509_V_OK) {
                    fail(HttpErrorKind::tls_certificate_rejected,
                         "HTTPS: TLS certificate verification failed: "
                             + certificate_error_text(verify));
                    return;
                }
                X509* const peer = SSL_get1_peer_certificate(ssl);
                if (peer == nullptr) {
                    ERR_clear_error();
                    fail(HttpErrorKind::tls_certificate_rejected,
                         "HTTPS: peer did not present a certificate");
                    return;
                }
                X509_free(peer);
                do_write();
            }

            void do_write()
            {
                if (!arm_io_timeout("request write"))
                    return;
                std::shared_ptr<HttpsGetOperation> self = shared_from_this();
                http::async_write(
                    stream_,
                    request_,
                    [self](const error_code& ec, std::size_t) {
                        self->on_write(ec);
                    });
            }

            void on_write(const error_code& ec)
            {
                if (done_)
                    return;
                if (ec) {
                    if (is_timeout_error(ec)) {
                        fail(HttpErrorKind::timeout,
                             "HTTPS: request write timed out");
                        return;
                    }
                    std::string message =
                        "HTTPS: request write failed: " + ec.message();
                    if (is_ssl_error(ec)) {
                        const std::string detail = openssl_error_detail();
                        if (!detail.empty())
                            message += ": " + detail;
                    }
                    fail(HttpErrorKind::transport_failure, message);
                    return;
                }
                do_read();
            }

            void do_read()
            {
                if (!arm_io_timeout("response read"))
                    return;
                std::shared_ptr<HttpsGetOperation> self = shared_from_this();
                http::async_read_some(
                    stream_,
                    buffer_,
                    parser_,
                    [self](const error_code& ec, std::size_t) {
                        self->on_read(ec);
                    });
            }

            void on_read(const error_code& ec)
            {
                if (done_)
                    return;
                if (ec) {
                    if (ec == http::error::header_limit) {
                        fail(HttpErrorKind::header_too_large,
                             "HTTPS: response header exceeded "
                                 + std::to_string(options_.max_header_bytes)
                                 + " bytes");
                        return;
                    }
                    if (ec == http::error::body_limit) {
                        fail(HttpErrorKind::body_too_large,
                             "HTTPS: response body exceeded "
                                 + std::to_string(options_.max_body_bytes)
                                 + " bytes");
                        return;
                    }
                    if (ec == http::error::bad_alloc) {
                        fail(HttpErrorKind::internal_error,
                             "HTTPS: out of memory parsing HTTP response");
                        return;
                    }
                    if (is_timeout_error(ec)) {
                        fail(HttpErrorKind::timeout,
                             "HTTPS: response read timed out");
                        return;
                    }
                    if (ec == ssl::error::stream_truncated) {
                        fail(HttpErrorKind::malformed_response,
                             "HTTPS: TLS stream closed before the response completed");
                        return;
                    }
                    if (is_http_error(ec) || ec == net::error::eof) {
                        fail(HttpErrorKind::malformed_response,
                             "HTTPS: malformed HTTP response: " + ec.message());
                        return;
                    }
                    std::string message =
                        "HTTPS: response read failed: " + ec.message();
                    if (is_ssl_error(ec)) {
                        const std::string detail = openssl_error_detail();
                        if (!detail.empty())
                            message += ": " + detail;
                    }
                    fail(HttpErrorKind::transport_failure, message);
                    return;
                }
                if (parser_.is_done()) {
                    finish_response();
                    return;
                }
                do_read();
            }

            void finish_response()
            {
                http::response<http::string_body> message = parser_.release();
                const int status = message.result_int();
                if (status < 200 || status > 299) {
                    const std::string reason =
                        sanitize_log_text(copy_view(message.reason()), 128);
                    std::string text =
                        "HTTPS: HTTP status " + std::to_string(status);
                    if (!reason.empty())
                        text += " " + reason;
                    if (status >= 300 && status <= 399) {
                        text += " (redirects are not followed)";
                    }
                    fail(HttpErrorKind::http_status, text);
                    return;
                }

                response_.status = status;
                response_.reason =
                    sanitize_log_text(copy_view(message.reason()), 128);
                std::size_t header_count = 0;
                for (const auto& field : message.base()) {
                    if (++header_count > kMaxResponseHeaderFields) {
                        fail(HttpErrorKind::header_too_large,
                             "HTTPS: response has too many header fields");
                        return;
                    }
                    response_.headers.emplace_back(
                        copy_view(field.name_string()),
                        copy_view(field.value()));
                }
                response_.body = std::move(message.body());
                done_ = true;
                close_stream();
            }

            void fail(HttpErrorKind kind, const std::string& message)
            {
                if (done_)
                    return;
                done_ = true;
                failed_ = true;
                error_kind_ = kind;
                error_message_ = message;
                close_stream();
            }

            void close_stream() noexcept
            {
                try {
                    static_cast<void>(resolve_timer_.cancel());
                    resolver_.cancel();
                    stream_.next_layer().close();
                } catch (...) {
                }
            }

            net::io_context& io_;
            HttpUrl url_;
            HttpRequestOptions options_;
            std::string user_agent_;
            tcp::resolver resolver_;
            tcp::resolver::results_type endpoints_;
            beast::ssl_stream<beast::tcp_stream> stream_;
            net::steady_timer resolve_timer_;
            http::request<http::empty_body> request_;
            beast::flat_buffer buffer_;
            http::response_parser<http::string_body> parser_;
            HttpResponse response_;
            clock::time_point total_deadline_{};
            clock::time_point connect_deadline_{};
            HttpErrorKind error_kind_ = HttpErrorKind::internal_error;
            std::string error_message_;
            bool resolve_timed_out_ = false;
            bool failed_ = false;
            bool done_ = false;
        };
    } // namespace

    HttpError::HttpError(HttpErrorKind kind, const std::string& message)
        : std::runtime_error(message)
        , kind_(kind)
    {
    }

    HttpErrorKind
    HttpError::kind() const noexcept
    {
        return kind_;
    }

    std::string
    HttpUrl::host_header() const
    {
        std::string result;
        if (host_is_ipv6 || host.find(':') != std::string::npos)
            result = "[" + host + "]";
        else
            result = host;
        if (port != 443)
            result += ":" + std::to_string(port);
        return result;
    }

    std::optional<std::string>
    HttpResponse::header(const std::string& name) const
    {
        for (const auto& field : headers) {
            if (ascii_iequals(field.first, name))
                return field.second;
        }
        return std::nullopt;
    }

    HttpUrl
    parse_https_url(const std::string& url)
    {
        if (url.empty() || url.size() > kMaxUrlBytes) {
            throw std::invalid_argument(
                "HTTPS URL must be 1-8192 bytes");
        }
        for (unsigned char c : url) {
            if (c < 0x20 || c == 0x7f) {
                throw std::invalid_argument(
                    "HTTPS URL contains a control character");
            }
        }

        const std::string::size_type scheme_end = url.find("://");
        if (scheme_end == std::string::npos) {
            throw std::invalid_argument(
                "HTTPS URL has no scheme");
        }
        if (ascii_lower_string(url.substr(0, scheme_end)) != "https") {
            throw std::invalid_argument(
                "only https:// URLs are supported");
        }

        const std::string rest = url.substr(scheme_end + 3);
        if (rest.find('#') != std::string::npos) {
            throw std::invalid_argument(
                "HTTPS URL must not contain a fragment");
        }
        const std::string::size_type path_pos = rest.find_first_of("/?");
        const std::string authority = rest.substr(0, path_pos);
        if (authority.empty()) {
            throw std::invalid_argument(
                "HTTPS URL has no host");
        }
        if (authority.find('@') != std::string::npos) {
            throw std::invalid_argument(
                "HTTPS URL must not contain userinfo");
        }

        HttpUrl result;
        if (path_pos == std::string::npos) {
            result.target = "/";
        } else if (rest[path_pos] == '?') {
            result.target = "/" + rest.substr(path_pos);
        } else {
            result.target = rest.substr(path_pos);
        }

        if (authority[0] == '[') {
            const std::string::size_type close = authority.find(']');
            if (close == std::string::npos) {
                throw std::invalid_argument(
                    "HTTPS URL has an unterminated IPv6 literal");
            }
            const std::string literal = authority.substr(1, close - 1);
            if (literal.empty() || literal.find('%') != std::string::npos) {
                throw std::invalid_argument(
                    "HTTPS URL has an invalid IPv6 literal");
            }
            error_code ec;
            const net::ip::address_v6 address =
                net::ip::make_address_v6(literal, ec);
            if (ec) {
                throw std::invalid_argument(
                    "HTTPS URL has an invalid IPv6 literal");
            }
            result.host = address.to_string();
            result.host_is_ip = true;
            result.host_is_ipv6 = true;
            const std::string remainder = authority.substr(close + 1);
            if (!remainder.empty()) {
                if (remainder[0] != ':') {
                    throw std::invalid_argument(
                        "HTTPS URL has trailing characters after the IPv6 literal");
                }
                result.port = parse_port(remainder.substr(1));
            }
        } else {
            std::string host = authority;
            const std::string::size_type colon = authority.find(':');
            if (colon != std::string::npos) {
                if (authority.find(':', colon + 1) != std::string::npos) {
                    throw std::invalid_argument(
                        "HTTPS URL has an unbracketed IPv6 literal or extra ':'");
                }
                host = authority.substr(0, colon);
                result.port = parse_port(authority.substr(colon + 1));
            }
            if (host.empty()) {
                throw std::invalid_argument(
                    "HTTPS URL has no host");
            }
            error_code ec;
            const net::ip::address address = net::ip::make_address(host, ec);
            if (!ec) {
                result.host = address.to_string();
                result.host_is_ip = true;
                result.host_is_ipv6 = address.is_v6();
            } else {
                bool only_digits_and_dots = true;
                for (unsigned char c : host) {
                    if (!is_ascii_digit(c) && c != '.') {
                        only_digits_and_dots = false;
                        break;
                    }
                }
                if (only_digits_and_dots) {
                    throw std::invalid_argument(
                        "HTTPS URL has an invalid IPv4 address");
                }
                validate_dns_hostname(host);
                result.host = ascii_lower_string(host);
                result.host_is_ip = false;
                result.host_is_ipv6 = false;
            }
        }
        validate_http_url(result);
        return result;
    }

    void
    validate_http_request_options(const HttpRequestOptions& options)
    {
        if (options.connect_timeout <= std::chrono::milliseconds(0)) {
            throw std::invalid_argument(
                "HTTPS options: connect_timeout must be positive");
        }
        if (options.read_timeout <= std::chrono::milliseconds(0)) {
            throw std::invalid_argument(
                "HTTPS options: read_timeout must be positive");
        }
        if (options.total_timeout <= std::chrono::milliseconds(0)) {
            throw std::invalid_argument(
                "HTTPS options: total_timeout must be positive");
        }
        if (options.max_header_bytes == 0
            || options.max_header_bytes
                > static_cast<std::size_t>(std::numeric_limits<uint32_t>::max())) {
            throw std::invalid_argument(
                "HTTPS options: max_header_bytes must be 1-4294967295");
        }
        if (options.max_body_bytes == 0) {
            throw std::invalid_argument(
                "HTTPS options: max_body_bytes must be at least 1");
        }
        if (options.ca_bundle_path.find('\0') != std::string::npos) {
            throw std::invalid_argument(
                "HTTPS options: ca_bundle_path must not contain NUL");
        }
        for (unsigned char c : options.user_agent) {
            if (c < 0x20 || c >= 0x7f) {
                throw std::invalid_argument(
                    "HTTPS options: user_agent must be printable ASCII");
            }
        }
    }

    std::string
    default_http_user_agent()
    {
        return std::string("dqvn-http/") + DQVN_LIB_VER_VERSION;
    }

    HttpResponse
    HttpsTransport::get(const HttpUrl& url, const HttpRequestOptions& options)
    {
        validate_http_request_options(options);
        validate_http_url(url);
        const std::string user_agent =
            options.user_agent.empty() ? default_http_user_agent()
                                       : options.user_agent;
        try {
            HttpIoContextLease io_lease;
            net::io_context& io = io_lease.get();
            ssl::context context(ssl::context::tls_client);
            configure_tls_context(context, options);
            HttpResponse response;
            {
                std::shared_ptr<HttpsGetOperation> operation =
                    std::make_shared<HttpsGetOperation>(
                        io, context, url, options, user_agent);
                response = operation->run();
            }
            Log::debug() << "https: GET " << url.host_header() << " -> "
                         << response.status << " ("
                         << response.body.size() << " body bytes)";
            return response;
        } catch (const HttpError& e) {
            Log::debug() << "https: GET " << url.host_header() << " failed: "
                         << e.what();
            throw;
        } catch (const std::invalid_argument&) {
            throw;
        } catch (const std::exception& e) {
            throw HttpError(HttpErrorKind::internal_error,
                            std::string("HTTPS: ") + e.what());
        }
    }

    HttpClient::HttpClient(std::shared_ptr<HttpTransport> transport)
        : transport_(std::move(transport))
    {
        if (!transport_)
            transport_ = std::make_shared<HttpsTransport>();
    }

    HttpResponse
    HttpClient::get(const std::string& url,
                    const HttpRequestOptions& options) const
    {
        validate_http_request_options(options);
        const HttpUrl parsed = parse_https_url(url);
        return transport_->get(parsed, options);
    }

    HttpResponse
    https_get(const std::string& url, const HttpRequestOptions& options)
    {
        HttpClient client;
        return client.get(url, options);
    }

    // ---------------------------------------------------------------------
    // Bounded worker dispatch
    // ---------------------------------------------------------------------

    struct HttpDispatcher::Impl
    {
        struct Task
        {
            std::string url;
            std::function<void(HttpDispatchResult)> on_done;
            HttpRequestOptions options;
        };

        Impl(std::size_t max_workers,
             std::size_t max_pending,
             std::shared_ptr<HttpTransport> transport)
            : client(std::move(transport))
            , max_pending(max_pending)
        {
            if (max_workers == 0) {
                throw std::invalid_argument(
                    "HttpDispatcher: max_workers must be at least 1");
            }
            if (max_pending == 0) {
                throw std::invalid_argument(
                    "HttpDispatcher: max_pending must be at least 1");
            }
            workers.reserve(max_workers);
            try {
                for (std::size_t i = 0; i < max_workers; ++i)
                    workers.emplace_back(&Impl::thread_entry, this);
            } catch (...) {
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    stopping = true;
                }
                notify.notify_all();
                for (std::thread& worker : workers) {
                    if (worker.joinable())
                        worker.join();
                }
                throw;
            }
        }

        ~Impl()
        {
            shutdown();
        }

        static void thread_entry(Impl* impl)
        {
            impl->worker_loop();
        }

        void worker_loop()
        {
            for (;;) {
                Task task;
                {
                    std::unique_lock<std::mutex> lock(mutex);
                    notify.wait(lock, [this]() {
                        return stopping || !queue.empty();
                    });
                    if (stopping)
                        return;
                    task = std::move(queue.front());
                    queue.pop_front();
                }
                run_task(task);
            }
        }

        void run_task(Task& task)
        {
            HttpDispatchResult result;
            try {
                result.response = client.get(task.url, task.options);
                result.ok = true;
            } catch (const HttpError& e) {
                result.ok = false;
                result.error_kind = e.kind();
                result.error_message = e.what();
            } catch (const std::invalid_argument& e) {
                result.ok = false;
                result.error_kind = HttpErrorKind::invalid_url;
                result.error_message = e.what();
            } catch (const std::exception& e) {
                result.ok = false;
                result.error_kind = HttpErrorKind::internal_error;
                result.error_message = e.what();
            } catch (...) {
                result.ok = false;
                result.error_kind = HttpErrorKind::internal_error;
                result.error_message = "unknown exception";
            }
            try {
                task.on_done(std::move(result));
            } catch (const std::exception& e) {
                Log::warn() << "https: dispatcher callback threw: " << e.what();
            } catch (...) {
                Log::warn() << "https: dispatcher callback threw an unknown exception";
            }
        }

        bool submit(const std::string& url,
                    Callback on_done,
                    const HttpRequestOptions& options)
        {
            if (!on_done) {
                throw std::invalid_argument(
                    "HttpDispatcher::submit: callback is empty");
            }
            validate_http_request_options(options);
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (stopping || queue.size() >= max_pending)
                    return false;
                Task task;
                task.url = url;
                task.on_done = std::move(on_done);
                task.options = options;
                queue.push_back(std::move(task));
            }
            notify.notify_one();
            return true;
        }

        std::size_t pending() const
        {
            std::lock_guard<std::mutex> lock(mutex);
            return queue.size();
        }

        void shutdown()
        {
            std::vector<std::thread> joinable;
            const std::thread::id self = std::this_thread::get_id();
            {
                std::lock_guard<std::mutex> lock(mutex);
                stopping = true;
                queue.clear();
                for (std::thread& worker : workers) {
                    if (!worker.joinable() || worker.get_id() == self)
                        continue;
                    joinable.push_back(std::move(worker));
                }
            }
            notify.notify_all();
            for (std::thread& worker : joinable) {
                if (worker.joinable())
                    worker.join();
            }
        }

        HttpClient client;
        const std::size_t max_pending;
        mutable std::mutex mutex;
        std::condition_variable notify;
        std::deque<Task> queue;
        bool stopping = false;
        std::vector<std::thread> workers;
    };

    HttpDispatcher::HttpDispatcher(std::size_t max_workers,
                                   std::size_t max_pending,
                                   std::shared_ptr<HttpTransport> transport)
        : impl_(std::make_unique<Impl>(
              max_workers, max_pending, std::move(transport)))
    {
    }

    HttpDispatcher::~HttpDispatcher()
    {
        if (impl_)
            impl_->shutdown();
    }

    bool
    HttpDispatcher::submit(const std::string& url,
                           Callback on_done,
                           const HttpRequestOptions& options)
    {
        return impl_->submit(url, std::move(on_done), options);
    }

    std::size_t
    HttpDispatcher::pending() const
    {
        return impl_->pending();
    }

    void
    HttpDispatcher::shutdown()
    {
        if (impl_)
            impl_->shutdown();
    }
}
