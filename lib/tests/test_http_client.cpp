// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the bounded HTTPS GET client (HttpClient.h): strict URL
// parsing, per-request options, the injectable transport seam, worker
// dispatch, and real TLS exchanges against a local server using generated
// certificates.  No test touches the live network.

#include "HttpClient.h"

#include "test_support.h"

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>

#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <cppunit/extensions/HelperMacros.h>

namespace ssl = boost::asio::ssl;
using tcp = boost::asio::ip::tcp;
using boost::system::error_code;
using dqvn::HttpClient;
using dqvn::HttpRequestOptions;
using dqvn::HttpDispatchResult;
using dqvn::HttpDispatcher;
using dqvn::HttpError;
using dqvn::HttpErrorKind;
using dqvn::HttpResponse;
using dqvn::HttpTransport;
using dqvn::HttpUrl;

namespace
{

const std::chrono::milliseconds kWaitLimit(5000);

void
append_der_length(std::vector<uint8_t>& out, std::size_t length)
{
    if (length < 128) {
        out.push_back(static_cast<uint8_t>(length));
        return;
    }
    if (length <= 0xff) {
        out.push_back(0x81);
        out.push_back(static_cast<uint8_t>(length));
        return;
    }
    if (length <= 0xffff) {
        out.push_back(0x82);
        out.push_back(static_cast<uint8_t>((length >> 8) & 0xff));
        out.push_back(static_cast<uint8_t>(length & 0xff));
        return;
    }
    throw std::runtime_error("test: DER length too large");
}

std::vector<uint8_t>
der_tlv(uint8_t tag, const std::vector<uint8_t>& body)
{
    std::vector<uint8_t> out;
    out.push_back(tag);
    append_der_length(out, body.size());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

std::string
server_auth_eku_extension()
{
    // SEQUENCE { OID 1.3.6.1.5.5.7.3.1 (serverAuth) }
    std::vector<uint8_t> oid = {
        0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
    };
    const std::vector<uint8_t> sequence = der_tlv(0x30, oid);
    return std::string(sequence.begin(), sequence.end());
}

std::string
subject_alt_name_extension(const std::vector<std::string>& dns_names,
                           const std::vector<std::string>& ip_addresses)
{
    std::vector<uint8_t> body;
    for (const std::string& name : dns_names) {
        std::vector<uint8_t> value(name.begin(), name.end());
        const std::vector<uint8_t> entry = der_tlv(0x82, value);
        body.insert(body.end(), entry.begin(), entry.end());
    }
    for (const std::string& text : ip_addresses) {
        uint8_t tag = 0x87; // iPAddress
        std::vector<uint8_t> bytes;
        error_code ec;
        const boost::asio::ip::address address =
            boost::asio::ip::make_address(text, ec);
        if (ec)
            throw std::runtime_error("test: bad IP SAN " + text);
        if (address.is_v4()) {
            const auto raw = address.to_v4().to_bytes();
            bytes.assign(raw.begin(), raw.end());
        } else {
            const auto raw = address.to_v6().to_bytes();
            bytes.assign(raw.begin(), raw.end());
        }
        const std::vector<uint8_t> entry = der_tlv(tag, bytes);
        body.insert(body.end(), entry.begin(), entry.end());
    }
    const std::vector<uint8_t> sequence = der_tlv(0x30, body);
    return std::string(sequence.begin(), sequence.end());
}

struct TlsChain
{
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
};

TlsChain
make_tls_chain(const std::vector<std::string>& dns_sans,
               const std::vector<std::string>& ip_sans,
               bool expired = false)
{
    const int64_t now = static_cast<int64_t>(std::time(nullptr));

    dqvn_test::TestCertOptions ca_options;
    ca_options.common_name = "DQVN Test CA";
    ca_options.ec_curve = "prime256v1";
    ca_options.not_before = now - 3600;
    ca_options.not_after = now + 30 * 86400;
    ca_options.basic_constraints = "critical,CA:TRUE";
    ca_options.key_usage = "critical,keyCertSign,cRLSign";
    ca_options.add_ski = true;
    TlsChain chain;
    chain.ca = dqvn_test::make_test_certificate(ca_options);

    dqvn_test::TestCertOptions leaf_options;
    leaf_options.common_name = "localhost";
    leaf_options.ec_curve = "prime256v1";
    if (expired) {
        leaf_options.not_before = now - 7200;
        leaf_options.not_after = now - 3600;
    } else {
        leaf_options.not_before = now - 3600;
        leaf_options.not_after = now + 30 * 86400;
    }
    leaf_options.basic_constraints = "critical,CA:FALSE";
    leaf_options.key_usage = "critical,digitalSignature";
    leaf_options.extensions.push_back(
        {"2.5.29.37", false, server_auth_eku_extension()});
    leaf_options.extensions.push_back(
        {"2.5.29.17", false,
         subject_alt_name_extension(dns_sans, ip_sans)});
    leaf_options.issuer_cert_pem = chain.ca.cert_pem;
    leaf_options.issuer_key_pem = chain.ca.key_pem;
    leaf_options.add_ski = true;
    leaf_options.add_aki = true;
    chain.leaf = dqvn_test::make_test_certificate(leaf_options);
    return chain;
}

void
write_text_file(const std::filesystem::path& path, const std::string& text)
{
    std::ofstream out(path, std::ios::binary);
    out << text;
    if (!out)
        throw std::runtime_error("test: cannot write " + path.string());
}

dqvn_test::TestCert
make_unrelated_ca()
{
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    dqvn_test::TestCertOptions options;
    options.common_name = "Unrelated Test CA";
    options.ec_curve = "prime256v1";
    options.not_before = now - 3600;
    options.not_after = now + 30 * 86400;
    options.basic_constraints = "critical,CA:TRUE";
    options.key_usage = "critical,keyCertSign,cRLSign";
    options.add_ski = true;
    return dqvn_test::make_test_certificate(options);
}

std::string
make_http_response(int status,
                   const std::string& reason,
                   const std::string& body,
                   const std::vector<std::pair<std::string, std::string>>& headers = {})
{
    std::string out = "HTTP/1.1 " + std::to_string(status) + " " + reason + "\r\n";
    for (const auto& field : headers)
        out += field.first + ": " + field.second + "\r\n";
    out += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    out += "Connection: close\r\n\r\n";
    out += body;
    return out;
}

// A single-connection TLS server for the local tests.  It binds loopback port
// 0, accepts one connection, records the request header block and SNI, and
// writes a scripted raw response.  An empty response stalls the client.
class TestHttpsServer
{
public:
    explicit TestHttpsServer(const dqvn_test::TestCert& cert)
        : io_(dqvn_test::io_context_for_test())
        , context_(ssl::context::tls_server)
        , acceptor_(io_)
        , timer_(io_)
    {
        error_code ec;
        context_.use_certificate(boost::asio::buffer(cert.cert_pem),
                                 ssl::context::pem);
        context_.use_private_key(boost::asio::buffer(cert.key_pem),
                                 ssl::context::pem);
        SSL_CTX* const native = context_.native_handle();
        if (native == nullptr)
            throw std::runtime_error("test server: no TLS context");
        if (SSL_CTX_set_tlsext_servername_callback(
                native, &TestHttpsServer::sni_callback) != 1) {
            throw std::runtime_error("test server: cannot set SNI callback");
        }
        if (SSL_CTX_set_tlsext_servername_arg(native, this) != 1)
            throw std::runtime_error("test server: cannot set SNI argument");

        const tcp::endpoint endpoint(
            boost::asio::ip::make_address("127.0.0.1"), 0);
        acceptor_.open(endpoint.protocol(), ec);
        if (ec)
            throw std::runtime_error("test server: open failed: " + ec.message());
        acceptor_.bind(endpoint, ec);
        if (ec)
            throw std::runtime_error("test server: bind failed: " + ec.message());
        acceptor_.listen(boost::asio::socket_base::max_listen_connections, ec);
        if (ec)
            throw std::runtime_error("test server: listen failed: " + ec.message());
        port_ = acceptor_.local_endpoint(ec).port();
        if (ec)
            throw std::runtime_error(
                "test server: local_endpoint failed: " + ec.message());
    }

    ~TestHttpsServer()
    {
        stop();
    }

    TestHttpsServer(const TestHttpsServer&) = delete;
    TestHttpsServer& operator=(const TestHttpsServer&) = delete;

    uint16_t port() const { return port_; }

    void set_response(std::string raw) { response_ = std::move(raw); }
    void set_response_delay(std::chrono::milliseconds delay) { delay_ = delay; }
    void set_stall_handshake(bool stall) { stall_handshake_ = stall; }

    void set_tls_versions(int minimum, int maximum)
    {
        SSL_CTX* const native = context_.native_handle();
        if (SSL_CTX_set_min_proto_version(native, minimum) != 1)
            throw std::runtime_error("test server: cannot set minimum TLS version");
        if (SSL_CTX_set_max_proto_version(native, maximum) != 1)
            throw std::runtime_error("test server: cannot set maximum TLS version");
    }

    void start()
    {
        do_accept();
        thread_ = std::thread(&TestHttpsServer::thread_entry, this);
    }

    void stop()
    {
        if (thread_.joinable()) {
            io_.stop();
            thread_.join();
        }
    }

    std::string last_request;
    int connections = 0;
    bool sni_seen = false;
    std::string last_sni;

private:
    static constexpr std::size_t kMaxRequestBytes = 65536;

    static void thread_entry(TestHttpsServer* self)
    {
        self->io_.run();
    }

    static int sni_callback(SSL* ssl, int*, void* argument)
    {
        TestHttpsServer* const self = static_cast<TestHttpsServer*>(argument);
        const char* const name =
            SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
        if (name != nullptr) {
            self->sni_seen = true;
            self->last_sni = name;
        }
        return SSL_TLSEXT_ERR_OK;
    }

    void do_accept()
    {
        acceptor_.async_accept(
            [this](const error_code& ec, tcp::socket socket) {
                if (ec)
                    return;
                ++connections;
                stream_ = std::make_shared<ssl::stream<tcp::socket>>(
                    std::move(socket), context_);
                if (stall_handshake_)
                    return;
                stream_->async_handshake(
                    ssl::stream_base::server,
                    [this](const error_code& hs_ec) {
                        if (hs_ec)
                            return;
                        do_read_request();
                    });
            });
    }

    void do_read_request()
    {
        stream_->async_read_some(
            boost::asio::buffer(read_buffer_),
            [this](const error_code& ec, std::size_t bytes) {
                if (ec)
                    return;
                last_request.append(read_buffer_.data(), bytes);
                if (last_request.size() > kMaxRequestBytes)
                    return;
                if (last_request.find("\r\n\r\n") == std::string::npos) {
                    do_read_request();
                    return;
                }
                on_request_complete();
            });
    }

    void on_request_complete()
    {
        if (response_.empty())
            return; // stall the client
        if (delay_ > std::chrono::milliseconds(0)) {
            timer_.expires_after(delay_);
            timer_.async_wait([this](const error_code& ec) {
                if (!ec)
                    do_write_response();
            });
            return;
        }
        do_write_response();
    }

    void do_write_response()
    {
        boost::asio::async_write(
            *stream_,
            boost::asio::buffer(response_),
            [](const error_code&, std::size_t) {});
    }

    // The timer below makes this a timer-bearing context; destroying one on
    // Windows is the asio IOCP timer-thread teardown defect, so the context
    // is allocated by the test support layer and deliberately never freed.
    boost::asio::io_context& io_;
    ssl::context context_;
    tcp::acceptor acceptor_;
    boost::asio::steady_timer timer_;
    std::shared_ptr<ssl::stream<tcp::socket>> stream_;
    std::array<char, 4096> read_buffer_{};
    std::string response_;
    std::chrono::milliseconds delay_{0};
    uint16_t port_ = 0;
    bool stall_handshake_ = false;
    std::thread thread_;
};

// A transport stub recording the parsed URL and request options and returning
// a scripted response or throwing a scripted error.
class RecordingTransport : public HttpTransport
{
public:
    HttpResponse get(const HttpUrl& url,
                     const HttpRequestOptions& options) override
    {
        std::lock_guard<std::mutex> lock(mutex);
        ++calls;
        last_url = url;
        last_options = options;
        if (fail)
            throw HttpError(failure_kind, failure_message);
        return response;
    }

    std::mutex mutex;
    int calls = 0;
    HttpUrl last_url;
    HttpRequestOptions last_options;
    HttpResponse response;
    bool fail = false;
    HttpErrorKind failure_kind = HttpErrorKind::tls_certificate_rejected;
    std::string failure_message = "scripted transport failure";
};

// A transport stub that blocks each request on a gate, to exercise the
// bounded dispatcher without any network I/O.
class BlockingTransport : public HttpTransport
{
public:
    HttpResponse get(const HttpUrl& url,
                     const HttpRequestOptions& options) override
    {
        (void)options;
        {
            std::unique_lock<std::mutex> lock(mutex);
            ++active;
            max_active = std::max(max_active, active);
            started = true;
            cv.notify_all();
            cv.wait(lock, [this]() { return released; });
            --active;
        }
        if (url.target == "/fail")
            throw HttpError(HttpErrorKind::tls_certificate_rejected,
                            "blocking transport failure");
        HttpResponse response;
        response.status = 200;
        response.reason = "OK";
        response.body = "response:" + url.target;
        return response;
    }

    void wait_for_started(int count)
    {
        std::unique_lock<std::mutex> lock(mutex);
        const bool ok = cv.wait_for(lock, kWaitLimit, [this, count]() {
            return started_count_locked(count);
        });
        if (!ok)
            throw std::runtime_error("blocking transport did not start");
    }

    void release_all()
    {
        {
            std::lock_guard<std::mutex> lock(mutex);
            released = true;
        }
        cv.notify_all();
    }

    std::mutex mutex;
    std::condition_variable cv;
    int active = 0;
    int max_active = 0;
    int completed = 0;
    bool started = false;
    bool released = false;

private:
    bool started_count_locked(int count) const
    {
        return started && active >= count;
    }
};

bool
pump_until(boost::asio::io_context& io,
           std::chrono::milliseconds limit,
           const std::function<bool()>& done)
{
    const std::chrono::milliseconds step(10);
    for (std::chrono::milliseconds waited(0); waited <= limit; waited += step) {
        if (done())
            return true;
        io.restart();
        io.run_for(step);
        io.stop();
    }
    return done();
}

bool
wait_for_results(std::mutex& mutex,
                 std::condition_variable& cv,
                 const std::vector<HttpDispatchResult>* results,
                 std::size_t expected)
{
    std::unique_lock<std::mutex> lock(mutex);
    return cv.wait_for(lock, kWaitLimit, [&]() {
        return results->size() >= expected;
    });
}

void
expect_http_error_kind(const HttpClient& client,
                       const std::string& url,
                       HttpErrorKind expected,
                       const HttpRequestOptions& options = HttpRequestOptions{})
{
    try {
        (void)client.get(url, options);
        CPPUNIT_FAIL("expected HttpError for " + url);
    } catch (const HttpError& e) {
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "error kind for " + url + ": " + e.what(),
            expected,
            e.kind());
    }
}

HttpRequestOptions
base_options(const std::filesystem::path& ca_path)
{
    HttpRequestOptions options;
    options.ca_bundle_path = ca_path.string();
    options.connect_timeout = std::chrono::milliseconds(3000);
    options.read_timeout = std::chrono::milliseconds(3000);
    options.total_timeout = std::chrono::milliseconds(5000);
    return options;
}

} // namespace

class HttpClientSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HttpClientSuite);
    CPPUNIT_TEST(testParseHttpsUrlValid);
    CPPUNIT_TEST(testParseHttpsUrlRejects);
    CPPUNIT_TEST(testValidateRequestOptions);
    CPPUNIT_TEST(testMockTransportReturnsResponse);
    CPPUNIT_TEST(testMockTransportErrorPropagates);
    CPPUNIT_TEST(testLocalTlsSuccess);
    CPPUNIT_TEST(testDnsNameSniAndHostname);
    CPPUNIT_TEST(testWrongHostnameRejected);
    CPPUNIT_TEST(testUntrustedCaRejected);
    CPPUNIT_TEST(testExpiredCertificateRejected);
    CPPUNIT_TEST(testMinimumTlsVersion);
    CPPUNIT_TEST(testReadTimeout);
    CPPUNIT_TEST(testConnectDeadlineOnStalledHandshake);
    CPPUNIT_TEST(testConnectTimeoutStalledTcp);
    CPPUNIT_TEST(testTotalTimeout);
    CPPUNIT_TEST(testResponseHeaderLimit);
    CPPUNIT_TEST(testResponseBodyLimit);
    CPPUNIT_TEST(testMalformedHttpResponse);
    CPPUNIT_TEST(testHttpErrorStatus);
    CPPUNIT_TEST(testRedirectNotFollowed);
    CPPUNIT_TEST(testMissingCaBundle);
    CPPUNIT_TEST(testDispatcherConcurrencyAndErrors);
    CPPUNIT_TEST(testDispatcherQueueLimit);
    CPPUNIT_TEST_SUITE_END();

public:
    void testParseHttpsUrlValid();
    void testParseHttpsUrlRejects();
    void testValidateRequestOptions();
    void testMockTransportReturnsResponse();
    void testMockTransportErrorPropagates();
    void testLocalTlsSuccess();
    void testDnsNameSniAndHostname();
    void testWrongHostnameRejected();
    void testUntrustedCaRejected();
    void testExpiredCertificateRejected();
    void testMinimumTlsVersion();
    void testReadTimeout();
    void testConnectDeadlineOnStalledHandshake();
    void testConnectTimeoutStalledTcp();
    void testTotalTimeout();
    void testResponseHeaderLimit();
    void testResponseBodyLimit();
    void testMalformedHttpResponse();
    void testHttpErrorStatus();
    void testRedirectNotFollowed();
    void testMissingCaBundle();
    void testDispatcherConcurrencyAndErrors();
    void testDispatcherQueueLimit();
};

CPPUNIT_TEST_SUITE_REGISTRATION(HttpClientSuite);

void
HttpClientSuite::testParseHttpsUrlValid()
{
    HttpUrl url = dqvn::parse_https_url("https://example.com");
    CPPUNIT_ASSERT_EQUAL(std::string("example.com"), url.host);
    CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(443), url.port);
    CPPUNIT_ASSERT_EQUAL(std::string("/"), url.target);
    CPPUNIT_ASSERT(!url.host_is_ip);
    CPPUNIT_ASSERT(!url.host_is_ipv6);
    CPPUNIT_ASSERT_EQUAL(std::string("example.com"), url.host_header());

    url = dqvn::parse_https_url("HTTPS://EXAMPLE.com:8443/path?x=1");
    CPPUNIT_ASSERT_EQUAL(std::string("example.com"), url.host);
    CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(8443), url.port);
    CPPUNIT_ASSERT_EQUAL(std::string("/path?x=1"), url.target);
    CPPUNIT_ASSERT_EQUAL(std::string("example.com:8443"), url.host_header());

    url = dqvn::parse_https_url("https://127.0.0.1:443/");
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"), url.host);
    CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(443), url.port);
    CPPUNIT_ASSERT(url.host_is_ip);
    CPPUNIT_ASSERT(!url.host_is_ipv6);
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"), url.host_header());

    url = dqvn::parse_https_url("https://[::1]:8443/x%20y");
    CPPUNIT_ASSERT_EQUAL(std::string("::1"), url.host);
    CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(8443), url.port);
    CPPUNIT_ASSERT_EQUAL(std::string("/x%20y"), url.target);
    CPPUNIT_ASSERT(url.host_is_ip);
    CPPUNIT_ASSERT(url.host_is_ipv6);
    CPPUNIT_ASSERT_EQUAL(std::string("[::1]:8443"), url.host_header());

    url = dqvn::parse_https_url("https://[::1]/");
    CPPUNIT_ASSERT_EQUAL(std::string("[::1]"), url.host_header());

    url = dqvn::parse_https_url("https://example.com?a=b");
    CPPUNIT_ASSERT_EQUAL(std::string("/?a=b"), url.target);
}

void
HttpClientSuite::testParseHttpsUrlRejects()
{
    const std::vector<std::string> bad = {
        "",
        "example.com",
        "http://example.com/",
        "ftp://example.com/",
        "https://",
        "https:///path",
        "https://user@example.com/",
        "https://user:pass@example.com/",
        "https://example.com:0/",
        "https://example.com:65536/",
        "https://example.com:abc/",
        "https://example.com:+443/",
        "https://example.com:443x/",
        "https://example.com:/",
        "https://example.com:443:80/",
        "https://.example.com/",
        "https://example..com/",
        "https://-example.com/",
        "https://example-.com/",
        "https://exa_mple.com/",
        "https://999.1.1.1/",
        "https://[::1/",
        "https://[::1]x/",
        "https://[::1]:0/",
        "https://[::1%25eth0]/",
        "https://::1/",
        "https://example.com/a b",
        "https://example.com/a%zz",
        "https://example.com/a%2",
        "https://example.com/a\\b",
        "https://example.com/a\"b",
        "https://example.com/a<b>",
        "https://example.com/path#frag",
        "https://example.com/\x01",
        "https://example.com/" + std::string(9000, 'a'),
    };
    for (const std::string& text : bad) {
        CPPUNIT_ASSERT_THROW_MESSAGE(
            "should reject URL: " + text,
            dqvn::parse_https_url(text),
            std::invalid_argument);
    }
}

void
HttpClientSuite::testValidateRequestOptions()
{
    HttpRequestOptions options;
    dqvn::validate_http_request_options(options);

    options = HttpRequestOptions{};
    options.connect_timeout = std::chrono::milliseconds(0);
    CPPUNIT_ASSERT_THROW(dqvn::validate_http_request_options(options),
                         std::invalid_argument);

    options = HttpRequestOptions{};
    options.read_timeout = std::chrono::milliseconds(-1);
    CPPUNIT_ASSERT_THROW(dqvn::validate_http_request_options(options),
                         std::invalid_argument);

    options = HttpRequestOptions{};
    options.total_timeout = std::chrono::milliseconds(0);
    CPPUNIT_ASSERT_THROW(dqvn::validate_http_request_options(options),
                         std::invalid_argument);

    options = HttpRequestOptions{};
    options.max_header_bytes = 0;
    CPPUNIT_ASSERT_THROW(dqvn::validate_http_request_options(options),
                         std::invalid_argument);

    options = HttpRequestOptions{};
    options.max_header_bytes = static_cast<std::size_t>(
        std::numeric_limits<uint32_t>::max()) + 1;
    CPPUNIT_ASSERT_THROW(dqvn::validate_http_request_options(options),
                         std::invalid_argument);

    options = HttpRequestOptions{};
    options.max_body_bytes = 0;
    CPPUNIT_ASSERT_THROW(dqvn::validate_http_request_options(options),
                         std::invalid_argument);

    options = HttpRequestOptions{};
    options.ca_bundle_path = std::string("a\0b", 3);
    CPPUNIT_ASSERT_THROW(dqvn::validate_http_request_options(options),
                         std::invalid_argument);

    options = HttpRequestOptions{};
    options.user_agent = "agent\r\nInjected: yes";
    CPPUNIT_ASSERT_THROW(dqvn::validate_http_request_options(options),
                         std::invalid_argument);

    options = HttpRequestOptions{};
    options.user_agent = "agent\x80";
    CPPUNIT_ASSERT_THROW(dqvn::validate_http_request_options(options),
                         std::invalid_argument);

    CPPUNIT_ASSERT(!dqvn::default_http_user_agent().empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0),
                         dqvn::default_http_user_agent().rfind("dqvn-http/", 0));

    // Option defaults are the bounds chosen for the client.
    const HttpRequestOptions defaults;
    CPPUNIT_ASSERT(defaults.connect_timeout == std::chrono::milliseconds(10000));
    CPPUNIT_ASSERT(defaults.read_timeout == std::chrono::milliseconds(10000));
    CPPUNIT_ASSERT(defaults.total_timeout == std::chrono::milliseconds(30000));
    CPPUNIT_ASSERT_EQUAL(std::size_t(65536), defaults.max_header_bytes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(4194304), defaults.max_body_bytes);
    CPPUNIT_ASSERT(defaults.ca_bundle_path.empty());
    CPPUNIT_ASSERT(defaults.user_agent.empty());
}

void
HttpClientSuite::testMockTransportReturnsResponse()
{
    std::shared_ptr<RecordingTransport> transport =
        std::make_shared<RecordingTransport>();
    transport->response.status = 200;
    transport->response.reason = "OK";
    transport->response.headers = {
        {"X-Test", "one"},
        {"x-test", "two"},
        {"Content-Type", "text/plain"},
    };
    transport->response.body = "mock body";

    HttpRequestOptions options;
    options.user_agent = "mock/1";
    options.max_body_bytes = 1234;
    options.connect_timeout = std::chrono::milliseconds(123);
    options.read_timeout = std::chrono::milliseconds(456);
    options.total_timeout = std::chrono::milliseconds(789);
    HttpClient client(transport);
    const HttpResponse response =
        client.get("https://example.com/a/b?q=1", options);

    CPPUNIT_ASSERT_EQUAL(200, response.status);
    CPPUNIT_ASSERT_EQUAL(std::string("OK"), response.reason);
    CPPUNIT_ASSERT_EQUAL(std::string("mock body"), response.body);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), response.headers.size());
    CPPUNIT_ASSERT(response.header("x-test").has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("one"), *response.header("X-TEST"));
    CPPUNIT_ASSERT_EQUAL(std::string("text/plain"),
                         *response.header("content-type"));
    CPPUNIT_ASSERT(!response.header("missing").has_value());

    CPPUNIT_ASSERT_EQUAL(1, transport->calls);
    CPPUNIT_ASSERT_EQUAL(std::string("example.com"), transport->last_url.host);
    CPPUNIT_ASSERT_EQUAL(std::string("/a/b?q=1"), transport->last_url.target);
    CPPUNIT_ASSERT_EQUAL(std::string("mock/1"), transport->last_options.user_agent);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1234), transport->last_options.max_body_bytes);
    CPPUNIT_ASSERT(transport->last_options.connect_timeout
                   == std::chrono::milliseconds(123));
    CPPUNIT_ASSERT(transport->last_options.read_timeout
                   == std::chrono::milliseconds(456));
    CPPUNIT_ASSERT(transport->last_options.total_timeout
                   == std::chrono::milliseconds(789));

    // The same client instance takes a different option set on the next call.
    HttpRequestOptions second;
    second.total_timeout = std::chrono::milliseconds(4321);
    const HttpResponse second_response =
        client.get("https://second.example/x", second);
    CPPUNIT_ASSERT_EQUAL(200, second_response.status);
    CPPUNIT_ASSERT_EQUAL(2, transport->calls);
    CPPUNIT_ASSERT_EQUAL(std::string("second.example"),
                         transport->last_url.host);
    CPPUNIT_ASSERT_EQUAL(std::string("/x"), transport->last_url.target);
    CPPUNIT_ASSERT(transport->last_options.user_agent.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(4194304),
                         transport->last_options.max_body_bytes);
    CPPUNIT_ASSERT(transport->last_options.total_timeout
                   == std::chrono::milliseconds(4321));
}

void
HttpClientSuite::testMockTransportErrorPropagates()
{
    std::shared_ptr<RecordingTransport> transport =
        std::make_shared<RecordingTransport>();
    transport->fail = true;
    transport->failure_kind = HttpErrorKind::tls_certificate_rejected;
    transport->failure_message = "scripted failure";

    HttpClient client(transport);
    try {
        (void)client.get("https://example.com/", HttpRequestOptions{});
        CPPUNIT_FAIL("expected HttpError");
    } catch (const HttpError& e) {
        CPPUNIT_ASSERT_EQUAL(HttpErrorKind::tls_certificate_rejected, e.kind());
        CPPUNIT_ASSERT(std::string(e.what()).find("scripted failure")
                       != std::string::npos);
    }
}

void
HttpClientSuite::testLocalTlsSuccess()
{
    dqvn_test::TempDir dir("dqvn-http-tls");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    TestHttpsServer server(chain.leaf);
    server.set_response(make_http_response(
        200, "OK", "hello world",
        {{"Content-Type", "text/plain"}, {"X-Dqvn-Test", "yes"}}));
    server.start();

    HttpRequestOptions options = base_options(ca_path);
    options.user_agent = "unit-test/1";
    HttpClient client;
    const std::string url =
        "https://127.0.0.1:" + std::to_string(server.port()) + "/hello?x=1";
    const HttpResponse response = client.get(url, options);

    CPPUNIT_ASSERT_EQUAL(200, response.status);
    CPPUNIT_ASSERT_EQUAL(std::string("OK"), response.reason);
    CPPUNIT_ASSERT_EQUAL(std::string("hello world"), response.body);
    CPPUNIT_ASSERT_EQUAL(std::string("text/plain"),
                         *response.header("Content-Type"));
    CPPUNIT_ASSERT_EQUAL(std::string("yes"), *response.header("x-dqvn-test"));

    server.stop();
    CPPUNIT_ASSERT_EQUAL(1, server.connections);
    CPPUNIT_ASSERT(server.last_request.rfind("GET /hello?x=1 HTTP/1.1\r\n", 0)
                   == 0);
    CPPUNIT_ASSERT(server.last_request.find(
                       "Host: 127.0.0.1:" + std::to_string(server.port()) + "\r\n")
                   != std::string::npos);
    CPPUNIT_ASSERT(server.last_request.find("User-Agent: unit-test/1\r\n")
                   != std::string::npos);
    CPPUNIT_ASSERT(server.last_request.find("Connection: close\r\n")
                   != std::string::npos);
    CPPUNIT_ASSERT(!server.sni_seen);
}

void
HttpClientSuite::testDnsNameSniAndHostname()
{
    dqvn_test::TempDir dir("dqvn-http-sni");
    const TlsChain chain = make_tls_chain({"localhost"}, {});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    TestHttpsServer server(chain.leaf);
    server.set_response(make_http_response(200, "OK", "sni ok"));
    server.start();

    HttpClient client;
    const HttpRequestOptions options = base_options(ca_path);
    const std::string url =
        "https://localhost:" + std::to_string(server.port()) + "/";
    const HttpResponse response = client.get(url, options);
    CPPUNIT_ASSERT_EQUAL(200, response.status);
    CPPUNIT_ASSERT_EQUAL(std::string("sni ok"), response.body);
    server.stop();
    CPPUNIT_ASSERT(server.sni_seen);
    CPPUNIT_ASSERT_EQUAL(std::string("localhost"), server.last_sni);
}

void
HttpClientSuite::testWrongHostnameRejected()
{
    dqvn_test::TempDir dir("dqvn-http-hostname");
    const TlsChain chain = make_tls_chain({"other.example"}, {});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    TestHttpsServer server(chain.leaf);
    server.set_response(make_http_response(200, "OK", "should not arrive"));
    server.start();

    HttpClient client;
    const HttpRequestOptions options = base_options(ca_path);
    const std::string url =
        "https://127.0.0.1:" + std::to_string(server.port()) + "/";
    expect_http_error_kind(client, url, HttpErrorKind::tls_certificate_rejected, options);
    server.stop();
}

void
HttpClientSuite::testUntrustedCaRejected()
{
    dqvn_test::TempDir dir("dqvn-http-untrusted");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"});
    const dqvn_test::TestCert unrelated = make_unrelated_ca();
    const std::filesystem::path ca_path = dir.path() / "unrelated-ca.pem";
    write_text_file(ca_path, unrelated.cert_pem);

    TestHttpsServer server(chain.leaf);
    server.set_response(make_http_response(200, "OK", "should not arrive"));
    server.start();

    HttpClient client;
    const HttpRequestOptions options = base_options(ca_path);
    const std::string url =
        "https://127.0.0.1:" + std::to_string(server.port()) + "/";
    expect_http_error_kind(client, url, HttpErrorKind::tls_certificate_rejected, options);
    server.stop();
}

void
HttpClientSuite::testExpiredCertificateRejected()
{
    dqvn_test::TempDir dir("dqvn-http-expired");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"}, true);
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    TestHttpsServer server(chain.leaf);
    server.set_response(make_http_response(200, "OK", "should not arrive"));
    server.start();

    HttpClient client;
    const HttpRequestOptions options = base_options(ca_path);
    const std::string url =
        "https://127.0.0.1:" + std::to_string(server.port()) + "/";
    expect_http_error_kind(client, url, HttpErrorKind::tls_certificate_rejected, options);
    server.stop();
}

void
HttpClientSuite::testMinimumTlsVersion()
{
    dqvn_test::TempDir dir("dqvn-http-min-tls");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    TestHttpsServer server(chain.leaf);
    server.set_response(make_http_response(200, "OK", "should not arrive"));
    server.set_tls_versions(TLS1_VERSION, TLS1_1_VERSION);
    server.start();

    HttpClient client;
    const HttpRequestOptions options = base_options(ca_path);
    const std::string url =
        "https://127.0.0.1:" + std::to_string(server.port()) + "/";
    expect_http_error_kind(client, url, HttpErrorKind::tls_handshake_failure, options);
    server.stop();
}

void
HttpClientSuite::testReadTimeout()
{
    dqvn_test::TempDir dir("dqvn-http-read-timeout");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    TestHttpsServer server(chain.leaf);
    // No response: the server completes TLS, reads the request and stalls.
    server.start();

    HttpRequestOptions options = base_options(ca_path);
    options.read_timeout = std::chrono::milliseconds(200);
    options.total_timeout = std::chrono::milliseconds(3000);
    HttpClient client;
    const std::string url =
        "https://127.0.0.1:" + std::to_string(server.port()) + "/";
    const auto started = std::chrono::steady_clock::now();
    expect_http_error_kind(client, url, HttpErrorKind::timeout, options);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started);
    CPPUNIT_ASSERT(elapsed < std::chrono::milliseconds(2000));
    server.stop();
}

void
HttpClientSuite::testConnectDeadlineOnStalledHandshake()
{
    dqvn_test::TempDir dir("dqvn-http-connect-timeout");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    TestHttpsServer server(chain.leaf);
    server.set_stall_handshake(true);
    server.start();

    HttpRequestOptions options = base_options(ca_path);
    options.connect_timeout = std::chrono::milliseconds(200);
    options.read_timeout = std::chrono::milliseconds(2000);
    options.total_timeout = std::chrono::milliseconds(3000);
    HttpClient client;
    const std::string url =
        "https://127.0.0.1:" + std::to_string(server.port()) + "/";
    const auto started = std::chrono::steady_clock::now();
    expect_http_error_kind(client, url, HttpErrorKind::timeout, options);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started);
    CPPUNIT_ASSERT(elapsed < std::chrono::milliseconds(2000));
    server.stop();
}

void
HttpClientSuite::testConnectTimeoutStalledTcp()
{
    // A listener whose accept queue is full leaves further loopback connects
    // pending, giving a deterministic stalled TCP connect.  The client must
    // report timeout at connect_timeout instead of waiting for the operating
    // system's connect timeout.
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    tcp::acceptor acceptor(io);
    error_code ec;
    const tcp::endpoint listen_endpoint(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_endpoint.protocol(), ec);
    CPPUNIT_ASSERT(!ec);
    acceptor.bind(listen_endpoint, ec);
    CPPUNIT_ASSERT(!ec);
    acceptor.listen(1, ec);
    CPPUNIT_ASSERT(!ec);
    const uint16_t port = acceptor.local_endpoint(ec).port();
    CPPUNIT_ASSERT(!ec);

    struct Filler
    {
        std::shared_ptr<tcp::socket> socket;
        bool finished = false;
        error_code error;
    };
    std::vector<std::shared_ptr<Filler>> fillers;
    const tcp::endpoint target_endpoint(
        boost::asio::ip::make_address("127.0.0.1"), port);
    for (int i = 0; i < 8; ++i) {
        std::shared_ptr<Filler> filler = std::make_shared<Filler>();
        filler->socket = std::make_shared<tcp::socket>(io);
        std::shared_ptr<tcp::socket> socket = filler->socket;
        socket->async_connect(
            target_endpoint,
            [filler](const error_code& connect_ec) {
                filler->finished = true;
                filler->error = connect_ec;
            });
        fillers.push_back(filler);
    }

    const bool stalled = pump_until(io, std::chrono::milliseconds(500),
                                    [&fillers]() {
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
            error_code close_ec;
            filler->socket->close(close_ec);
        }
        pump_until(io, std::chrono::milliseconds(500), [&fillers]() {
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

    dqvn_test::TempDir dir("dqvn-http-connect-tcp");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    HttpRequestOptions options = base_options(ca_path);
    options.connect_timeout = std::chrono::milliseconds(200);
    options.read_timeout = std::chrono::milliseconds(1000);
    options.total_timeout = std::chrono::milliseconds(3000);
    HttpClient client;
    const std::string url =
        "https://127.0.0.1:" + std::to_string(port) + "/";
    const auto started = std::chrono::steady_clock::now();
    expect_http_error_kind(client, url, HttpErrorKind::timeout, options);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started);
    CPPUNIT_ASSERT(elapsed < std::chrono::milliseconds(2000));

    for (const std::shared_ptr<Filler>& filler : fillers) {
        error_code close_ec;
        filler->socket->close(close_ec);
    }
    pump_until(io, std::chrono::milliseconds(500), [&fillers]() {
        for (const std::shared_ptr<Filler>& filler : fillers) {
            if (!filler->finished)
                return false;
        }
        return true;
    });
    acceptor.close(ec);
}

void
HttpClientSuite::testTotalTimeout()
{
    dqvn_test::TempDir dir("dqvn-http-total-timeout");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    TestHttpsServer server(chain.leaf);
    server.set_response(make_http_response(200, "OK", "too late"));
    server.set_response_delay(std::chrono::milliseconds(1000));
    server.start();

    HttpRequestOptions options = base_options(ca_path);
    options.connect_timeout = std::chrono::milliseconds(1000);
    options.read_timeout = std::chrono::milliseconds(1000);
    options.total_timeout = std::chrono::milliseconds(200);
    HttpClient client;
    const std::string url =
        "https://127.0.0.1:" + std::to_string(server.port()) + "/";
    const auto started = std::chrono::steady_clock::now();
    expect_http_error_kind(client, url, HttpErrorKind::timeout, options);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started);
    CPPUNIT_ASSERT(elapsed < std::chrono::milliseconds(900));
    server.stop();
}

void
HttpClientSuite::testResponseHeaderLimit()
{
    dqvn_test::TempDir dir("dqvn-http-header-limit");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    TestHttpsServer server(chain.leaf);
    server.set_response(make_http_response(
        200, "OK", "body", {{"X-Large", std::string(2048, 'a')}}));
    server.start();

    HttpRequestOptions options = base_options(ca_path);
    options.max_header_bytes = 256;
    HttpClient client;
    const std::string url =
        "https://127.0.0.1:" + std::to_string(server.port()) + "/";
    expect_http_error_kind(client, url, HttpErrorKind::header_too_large, options);
    server.stop();
}

void
HttpClientSuite::testResponseBodyLimit()
{
    dqvn_test::TempDir dir("dqvn-http-body-limit");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    TestHttpsServer server(chain.leaf);
    server.set_response(make_http_response(200, "OK", std::string(4096, 'b')));
    server.start();

    HttpRequestOptions options = base_options(ca_path);
    options.max_body_bytes = 128;
    HttpClient client;
    const std::string url =
        "https://127.0.0.1:" + std::to_string(server.port()) + "/";
    expect_http_error_kind(client, url, HttpErrorKind::body_too_large, options);
    server.stop();
}

void
HttpClientSuite::testMalformedHttpResponse()
{
    dqvn_test::TempDir dir("dqvn-http-malformed");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    TestHttpsServer server(chain.leaf);
    server.set_response("this is not an HTTP response\r\n\r\n");
    server.start();

    HttpClient client;
    const HttpRequestOptions options = base_options(ca_path);
    const std::string url =
        "https://127.0.0.1:" + std::to_string(server.port()) + "/";
    expect_http_error_kind(client, url, HttpErrorKind::malformed_response, options);
    server.stop();
}

void
HttpClientSuite::testHttpErrorStatus()
{
    dqvn_test::TempDir dir("dqvn-http-status");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    for (const int status : {404, 500}) {
        TestHttpsServer server(chain.leaf);
        server.set_response(make_http_response(
            status, status == 404 ? "Not Found" : "Internal Server Error",
            "error body"));
        server.start();

        HttpClient client;
        const HttpRequestOptions options = base_options(ca_path);
        const std::string url =
            "https://127.0.0.1:" + std::to_string(server.port()) + "/";
        try {
            (void)client.get(url, options);
            CPPUNIT_FAIL("expected HTTP status error");
        } catch (const HttpError& e) {
            CPPUNIT_ASSERT_EQUAL(HttpErrorKind::http_status, e.kind());
            CPPUNIT_ASSERT(std::string(e.what()).find(std::to_string(status))
                           != std::string::npos);
        }
        server.stop();
    }
}

void
HttpClientSuite::testRedirectNotFollowed()
{
    dqvn_test::TempDir dir("dqvn-http-redirect");
    const TlsChain chain = make_tls_chain({"localhost"}, {"127.0.0.1"});
    const std::filesystem::path ca_path = dir.path() / "ca.pem";
    write_text_file(ca_path, chain.ca.cert_pem);

    TestHttpsServer server(chain.leaf);
    server.set_response(make_http_response(
        302, "Found", "",
        {{"Location", "https://example.invalid/elsewhere"}}));
    server.start();

    HttpClient client;
    const HttpRequestOptions options = base_options(ca_path);
    const std::string url =
        "https://127.0.0.1:" + std::to_string(server.port()) + "/start";
    try {
        (void)client.get(url, options);
        CPPUNIT_FAIL("expected redirect status error");
    } catch (const HttpError& e) {
        CPPUNIT_ASSERT_EQUAL(HttpErrorKind::http_status, e.kind());
        CPPUNIT_ASSERT(std::string(e.what()).find("302")
                       != std::string::npos);
        CPPUNIT_ASSERT(std::string(e.what()).find("redirect")
                       != std::string::npos);
    }
    server.stop();
    CPPUNIT_ASSERT_EQUAL(1, server.connections);
    CPPUNIT_ASSERT(server.last_request.rfind("GET /start HTTP/1.1", 0) == 0);
}

void
HttpClientSuite::testMissingCaBundle()
{
    dqvn_test::TempDir dir("dqvn-http-ca-missing");
    HttpRequestOptions options;
    options.ca_bundle_path = (dir.path() / "does-not-exist.pem").string();
    HttpClient client;
    try {
        (void)client.get("https://127.0.0.1:1/", options);
        CPPUNIT_FAIL("expected CA store error");
    } catch (const HttpError& e) {
        CPPUNIT_ASSERT_EQUAL(HttpErrorKind::ca_store, e.kind());
    }
}

void
HttpClientSuite::testDispatcherConcurrencyAndErrors()
{
    std::shared_ptr<BlockingTransport> transport =
        std::make_shared<BlockingTransport>();
    HttpDispatcher dispatcher(2, 8, transport);

    std::mutex result_mutex;
    std::condition_variable result_cv;
    std::vector<HttpDispatchResult> results;
    const auto record = [&](HttpDispatchResult result) {
        {
            std::lock_guard<std::mutex> lock(result_mutex);
            results.push_back(std::move(result));
        }
        result_cv.notify_all();
    };

    CPPUNIT_ASSERT(dispatcher.submit("https://example.invalid/one", record));
    CPPUNIT_ASSERT(dispatcher.submit("https://example.invalid/two", record));
    transport->wait_for_started(2);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), dispatcher.pending());

    CPPUNIT_ASSERT(dispatcher.submit("https://example.invalid/fail", record));
    CPPUNIT_ASSERT(dispatcher.submit("https://example.invalid/four", record));
    CPPUNIT_ASSERT(dispatcher.submit("http://not-https.example/", record));
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), dispatcher.pending());
    transport->release_all();

    CPPUNIT_ASSERT(wait_for_results(result_mutex, result_cv, &results, 5));
    std::lock_guard<std::mutex> lock(result_mutex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(5), results.size());
    CPPUNIT_ASSERT_EQUAL(2, transport->max_active);
    int successes = 0;
    int failures = 0;
    int invalid_urls = 0;
    for (const HttpDispatchResult& result : results) {
        if (result.ok) {
            ++successes;
            CPPUNIT_ASSERT_EQUAL(200, result.response.status);
            CPPUNIT_ASSERT(result.response.body.rfind("response:/", 0) == 0);
        } else if (result.error_kind == HttpErrorKind::invalid_url) {
            ++invalid_urls;
            CPPUNIT_ASSERT(result.response.body.empty());
        } else {
            ++failures;
            CPPUNIT_ASSERT_EQUAL(HttpErrorKind::tls_certificate_rejected,
                                 result.error_kind);
            CPPUNIT_ASSERT(std::string(result.error_message).find(
                               "blocking transport failure")
                           != std::string::npos);
        }
    }
    CPPUNIT_ASSERT_EQUAL(3, successes);
    CPPUNIT_ASSERT_EQUAL(1, failures);
    CPPUNIT_ASSERT_EQUAL(1, invalid_urls);
}

void
HttpClientSuite::testDispatcherQueueLimit()
{
    std::shared_ptr<BlockingTransport> transport =
        std::make_shared<BlockingTransport>();
    HttpDispatcher dispatcher(1, 1, transport);
    std::atomic<int> callbacks{0};
    const auto record = [&callbacks](HttpDispatchResult) { ++callbacks; };

    CPPUNIT_ASSERT(dispatcher.submit("https://example.invalid/one", record));
    transport->wait_for_started(1);
    CPPUNIT_ASSERT(dispatcher.submit("https://example.invalid/two", record));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dispatcher.pending());
    // Queue is full: submit reports false and does not invoke the callback.
    CPPUNIT_ASSERT(!dispatcher.submit("https://example.invalid/three", record));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dispatcher.pending());

    transport->release_all();
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
    while (callbacks.load() < 2
           && std::chrono::steady_clock::now() < deadline) {
        dqvn_test::sleep_ms(5);
    }
    CPPUNIT_ASSERT_EQUAL(2, callbacks.load());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), dispatcher.pending());
}
