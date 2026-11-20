// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::Platform (per-OS singleton, hostname, pid, config
// directory, strptime, timegm, public IP enumeration) and for
// dqvn::PublicIpAddress (address classification, CIDR matching, filtering,
// IRC identity encoding/decoding).

#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <thread>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "Platform.h"
#include "PublicIpAddress.h"
#include "test_support.h"

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>

#include <cppunit/extensions/HelperMacros.h>

// ---------------------------------------------------------------------------
// PlatformSuite
// ---------------------------------------------------------------------------

// The compile-time operating system, mirroring the single #ifdef in
// Platform::instance().  Only the __linux__ branch is exercised by CI.
static std::string
expected_os_name()
{
#ifdef __linux__
    return "linux";
#elif defined(__APPLE__)
    return "macos";
#elif defined(_WIN32)
    return "windows";
#else
#error "PlatformSuite: unsupported compile-time operating system"
#endif
}

// Give environment variable `name` the text of `value`, or unset it when
// `value` is empty, matching what dqvn_test::env_get() returns for an unset
// variable.
static void
env_assign(const char* name, const std::optional<std::string>& value)
{
    if (value.has_value())
        dqvn_test::env_set(name, *value);
    else
        dqvn_test::env_unset(name);
}

class PlatformSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(PlatformSuite);
    CPPUNIT_TEST(testSingleton);
    CPPUNIT_TEST(testOsName);
    CPPUNIT_TEST(testHostname);
    CPPUNIT_TEST(testPid);
    CPPUNIT_TEST(testConfigDirectory);
    CPPUNIT_TEST(testConfigDirectoryEnv);
    CPPUNIT_TEST(testConfigDirectoryOverride);
    CPPUNIT_TEST(testStrptime);
    CPPUNIT_TEST(testTimegm);
    CPPUNIT_TEST(testPublicIpAddresses);
    CPPUNIT_TEST(testResolveDns);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSingleton();
    void testOsName();
    void testHostname();
    void testPid();
    void testConfigDirectory();
    void testConfigDirectoryEnv();
    void testConfigDirectoryOverride();
    void testStrptime();
    void testTimegm();
    void testPublicIpAddresses();
    void testResolveDns();
};

CPPUNIT_TEST_SUITE_REGISTRATION(PlatformSuite);

void
PlatformSuite::testSingleton()
{
    dqvn::Platform& a = dqvn::Platform::instance();
    dqvn::Platform& b = dqvn::Platform::instance();
    CPPUNIT_ASSERT(&a == &b);
}

void
PlatformSuite::testOsName()
{
    // The singleton must return the implementation for the compile-time OS.
    CPPUNIT_ASSERT_EQUAL(expected_os_name(), dqvn::Platform::instance().os_name());
}

void
PlatformSuite::testHostname()
{
    // The real hostname() reads the system hostname; this only guards against
    // an empty result.  All implementations are bounded by a 256-byte buffer
    // (Windows' MAX_COMPUTERNAME_LENGTH is well under that).
    const std::string host = dqvn::Platform::instance().hostname();
    CPPUNIT_ASSERT(!host.empty());
    CPPUNIT_ASSERT(host.size() <= 256);
}

void
PlatformSuite::testPid()
{
    // A real process ID is always positive; the old stub returned 0.
    const int64_t pid = dqvn::Platform::instance().pid();
    CPPUNIT_ASSERT(pid > 0);
    // The PID is stable for the lifetime of the process.
    CPPUNIT_ASSERT_EQUAL(pid, dqvn::Platform::instance().pid());
}

void
PlatformSuite::testConfigDirectory()
{
    // The config directory is dqvn-specific and absolute on every platform
    // (Linux XDG, macOS Application Support, Windows %LOCALAPPDATA%, or the
    // dqvn-specific override), so this runs against whichever implementation is
    // compiled in; only the Linux build is verified here.
    const std::string dir = dqvn::Platform::instance().config_directory();
    CPPUNIT_ASSERT(!dir.empty());
    CPPUNIT_ASSERT(std::filesystem::path(dir).is_absolute());
    CPPUNIT_ASSERT_EQUAL(std::string("dqvn"),
                         std::filesystem::path(dir).filename().string());
}

void
PlatformSuite::testConfigDirectoryEnv()
{
    // The governing environment variable differs per OS: the __linux__ branch
    // ($XDG_CONFIG_HOME with a $HOME/.config fallback) and the Windows branch
    // (%LOCALAPPDATA%) are exercised; the macOS branch ($HOME/Library/Application
    // Support) runs this as a no-op.  The dqvn-specific override, which applies
    // to every platform, is covered by testConfigDirectoryOverride.
#ifdef __linux__
    const std::optional<std::string> saved_xdg = dqvn_test::env_get("XDG_CONFIG_HOME");
    const std::optional<std::string> saved_home = dqvn_test::env_get("HOME");
    const std::optional<std::string> saved_override = dqvn_test::env_get("DQVN_CONFIG_HOME");

    // The dqvn-specific override outranks the XDG variable, so clear it to
    // observe the XDG behavior.
    dqvn_test::env_unset("DQVN_CONFIG_HOME");

    // $XDG_CONFIG_HOME wins when set.
    dqvn_test::env_set("XDG_CONFIG_HOME", "/tmp/dqvn-xdg");
    dqvn_test::env_set("HOME", "/tmp/dqvn-home");
    const std::string xdg_dir = dqvn::Platform::instance().config_directory();

    // Without XDG_CONFIG_HOME, fall back to $HOME/.config.
    dqvn_test::env_unset("XDG_CONFIG_HOME");
    const std::string home_dir = dqvn::Platform::instance().config_directory();

    // Without either, the location cannot be determined.
    dqvn_test::env_unset("HOME");
    bool threw = false;
    try {
        (void)dqvn::Platform::instance().config_directory();
    } catch (const std::runtime_error&) {
        threw = true;
    }

    // Restore the environment before asserting so a failure cannot leak state.
    env_assign("XDG_CONFIG_HOME", saved_xdg);
    env_assign("HOME", saved_home);
    env_assign("DQVN_CONFIG_HOME", saved_override);

    CPPUNIT_ASSERT_EQUAL((std::filesystem::path("/tmp/dqvn-xdg") / "dqvn").string(), xdg_dir);
    CPPUNIT_ASSERT_EQUAL((std::filesystem::path("/tmp/dqvn-home") / ".config" / "dqvn").string(), home_dir);
    CPPUNIT_ASSERT(threw);
#elif defined(_WIN32)
    // Windows reads %LOCALAPPDATA% (local application data).  The dqvn-specific
    // override outranks it, so clear that first.
    const std::optional<std::string> saved_local_appdata =
        dqvn_test::env_get("LOCALAPPDATA");
    const std::optional<std::string> saved_override =
        dqvn_test::env_get("DQVN_CONFIG_HOME");
    dqvn_test::env_unset("DQVN_CONFIG_HOME");

    dqvn_test::env_set("LOCALAPPDATA", "C:\\users\\test\\AppData\\Local");
    const std::string local_appdata_dir =
        dqvn::Platform::instance().config_directory();

    // Without %LOCALAPPDATA%, the location cannot be determined.
    dqvn_test::env_unset("LOCALAPPDATA");
    bool threw = false;
    try {
        (void)dqvn::Platform::instance().config_directory();
    } catch (const std::runtime_error&) {
        threw = true;
    }

    // Restore the environment before asserting so a failure cannot leak state.
    env_assign("LOCALAPPDATA", saved_local_appdata);
    env_assign("DQVN_CONFIG_HOME", saved_override);

    CPPUNIT_ASSERT_EQUAL(
        (std::filesystem::path("C:\\users\\test\\AppData\\Local") / "dqvn").string(),
        local_appdata_dir);
    CPPUNIT_ASSERT(threw);
#endif
}

void
PlatformSuite::testConfigDirectoryOverride()
{
    // $DQVN_CONFIG_HOME is the dqvn-specific override of the configuration
    // directory.  Unlike the per-OS conventions it applies on every platform,
    // which is what lets the node and client tests point it at a scratch
    // directory: a test run then writes its default config, node identity, peer
    // cache, client cache, and log file there instead of in the operator's real
    // config directory, on macOS and Windows just as on Linux.
    const std::optional<std::string> saved_override = dqvn_test::env_get("DQVN_CONFIG_HOME");
    const std::optional<std::string> saved_xdg = dqvn_test::env_get("XDG_CONFIG_HOME");

    // A set, non-empty override names the parent of the dqvn directory, the
    // shape $XDG_CONFIG_HOME has, and wins over the platform convention: here
    // even the XDG variable, which the Linux build would otherwise consult,
    // names somewhere else.
    dqvn_test::env_set("DQVN_CONFIG_HOME", "/tmp/dqvn-override");
    dqvn_test::env_set("XDG_CONFIG_HOME", "/tmp/dqvn-xdg-loses");
    const std::string overridden = dqvn::Platform::instance().config_directory();

    // An empty override counts as unset, so the platform convention applies.
    dqvn_test::env_set("DQVN_CONFIG_HOME", "");
    const std::string fallback = dqvn::Platform::instance().config_directory();

    // Restore the environment before asserting so a failure cannot leak state.
    env_assign("DQVN_CONFIG_HOME", saved_override);
    env_assign("XDG_CONFIG_HOME", saved_xdg);

    CPPUNIT_ASSERT_EQUAL((std::filesystem::path("/tmp/dqvn-override") / "dqvn").string(),
                         overridden);
    // The fallback is the platform's own location: absolute, named dqvn, and
    // not the override.
    CPPUNIT_ASSERT(std::filesystem::path(fallback).is_absolute());
    CPPUNIT_ASSERT_EQUAL(std::string("dqvn"),
                         std::filesystem::path(fallback).filename().string());
    CPPUNIT_ASSERT(fallback != overridden);
}

void
PlatformSuite::testStrptime()
{
    // strptime() documents POSIX strptime(3) semantics; the Linux and macOS
    // builds implement them directly with ::strptime(), while the Windows build
    // approximates them with std::get_time().  Only the POSIX (Linux) behavior
    // is verified here.
    dqvn::Platform& platform = dqvn::Platform::instance();

    // A full parse sets every field named by the format.  Callers must
    // zero-initialize the tm, because strptime leaves fields it does not set
    // untouched.
    struct tm full {};
    const size_t n_full = platform.strptime("2026-08-10 14:30:59", "%Y-%m-%d %H:%M:%S", full);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(19), n_full);
    CPPUNIT_ASSERT_EQUAL(2026 - 1900, full.tm_year);    // years since 1900
    CPPUNIT_ASSERT_EQUAL(8 - 1, full.tm_mon);           // zero-based month
    CPPUNIT_ASSERT_EQUAL(10, full.tm_mday);
    CPPUNIT_ASSERT_EQUAL(14, full.tm_hour);
    CPPUNIT_ASSERT_EQUAL(30, full.tm_min);
    CPPUNIT_ASSERT_EQUAL(59, full.tm_sec);

    // A compact format parses the same way.
    struct tm compact {};
    const size_t n_compact = platform.strptime("20260810", "%Y%m%d", compact);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(8), n_compact);
    CPPUNIT_ASSERT_EQUAL(2026 - 1900, compact.tm_year);
    CPPUNIT_ASSERT_EQUAL(8 - 1, compact.tm_mon);
    CPPUNIT_ASSERT_EQUAL(10, compact.tm_mday);

    // The format need not consume the whole input: trailing characters are
    // ignored, and only the parsed prefix is counted.
    struct tm prefix {};
    const size_t n_prefix = platform.strptime("2026-08-10Z", "%Y-%m-%d", prefix);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(10), n_prefix);

    // Any mismatch fails the whole parse, returning 0: empty input, a string
    // that is not a date, and an out-of-range field value.  Rejecting month 13
    // / day 40 is the canonical POSIX behavior (glibc rejects it); the Windows
    // std::get_time approximation is not guaranteed to.
    struct tm bad {};
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), platform.strptime("", "%Y-%m-%d", bad));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), platform.strptime("not-a-date", "%Y-%m-%d", bad));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), platform.strptime("2026-13-40", "%Y-%m-%d", bad));
}

void
PlatformSuite::testTimegm()
{
    // timegm() converts a broken-down UTC time to epoch seconds without ever
    // consulting the local timezone.  The Linux and macOS builds use the
    // BSD-origin timegm(); the Windows build converts arithmetically (its CRT
    // covers only 1970-3000).
    dqvn::Platform& platform = dqvn::Platform::instance();

    // Known instant, verified with `date -u -d "2026-08-10 14:30:59" +%s`.
    struct tm known {};
    (void)platform.strptime("2026-08-10 14:30:59", "%Y-%m-%d %H:%M:%S", known);
    CPPUNIT_ASSERT_EQUAL(static_cast<time_t>(1786372259), platform.timegm(known));

    // Unlike mktime(), the result must not depend on the local timezone: the
    // same broken-down UTC time yields the same epoch for any TZ.  (POSIX TZ
    // strings are used so the test needs no tzdata.)  EST5 and PST8 differ by
    // 3 hours, so a timezone-sensitive conversion would produce different
    // results here.  The Windows implementation never consults TZ either, but
    // tzset() is a POSIX call, so this check is POSIX-only.
#ifndef _WIN32
    const std::optional<std::string> saved_tz = dqvn_test::env_get("TZ");
    dqvn_test::env_set("TZ", "EST5");           // UTC-5
    ::tzset();
    const time_t east = platform.timegm(known);
    dqvn_test::env_set("TZ", "PST8");           // UTC-8
    ::tzset();
    const time_t west = platform.timegm(known);
    // Restore the environment before asserting so a failure cannot leak state.
    env_assign("TZ", saved_tz);
    ::tzset();
    CPPUNIT_ASSERT_EQUAL(east, west);
#endif

    // Out-of-range fields are normalized into calendar range, as with
    // mktime(): month 13 of 2026 is January of 2027.
    // (`date -u -d "2027-01-01 00:00:00" +%s` == 1798761600.)
    struct tm roll {};
    roll.tm_year = 2026 - 1900;
    roll.tm_mon = 12;                   // month 13
    roll.tm_mday = 1;
    CPPUNIT_ASSERT_EQUAL(static_cast<time_t>(1798761600), platform.timegm(roll));
}

void
PlatformSuite::testPublicIpAddresses()
{
    // The full enumeration + fallback path.  On a host with a public IPv4
    // interface no network is used; otherwise the ipify fallback runs, which
    // needs outbound access to http://api.ipify.org/.  In an environment with
    // neither (an offline sandbox), the method throws; that is an environment
    // limitation, not a code failure, so report it and pass.  The filtering
    // logic itself is covered deterministically by PublicIpAddressSuite.
    std::vector<std::string> addresses;
    try {
        addresses = dqvn::Platform::instance().public_ip_addresses();
    } catch (const std::runtime_error& e) {
        std::cout << "testPublicIpAddresses: skipped (no public IPv4 and ipify unreachable): "
                  << e.what() << std::endl;
        return;
    }

    // On success the result holds only distinct public addresses, in order,
    // and always includes a public IPv4.
    CPPUNIT_ASSERT(!addresses.empty());
    bool saw_ipv4 = false;
    std::set<std::string> seen;
    for (const std::string& text : addresses) {
        boost::system::error_code ec;
        const boost::asio::ip::address addr = boost::asio::ip::make_address(text, ec);
        CPPUNIT_ASSERT_MESSAGE("public_ip_addresses returned an unparseable address: " + text, !ec);
        CPPUNIT_ASSERT_MESSAGE("public_ip_addresses returned a non-public address: " + text,
                               dqvn::is_public_address(addr));
        CPPUNIT_ASSERT_MESSAGE("public_ip_addresses returned a duplicate: " + text,
                               seen.insert(text).second);
        if (addr.is_v4())
            saw_ipv4 = true;
    }
    CPPUNIT_ASSERT(saw_ipv4);
}

void
PlatformSuite::testResolveDns()
{
    // resolve_dns() decodes each A/AAAA record of the list getaddrinfo()
    // returns and releases that list before returning, including on a path
    // where copying an address out throws.  Both lookups below use a literal
    // address, which getaddrinfo() parses itself, so neither consults a
    // resolver: the test is deterministic on a host with no network.
    dqvn::Platform& platform = dqvn::Platform::instance();

    const std::vector<boost::asio::ip::address> v4 = platform.resolve_dns("127.0.0.1");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), v4.size());
    CPPUNIT_ASSERT(v4[0].is_v4());
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"), v4[0].to_string());

    const std::vector<boost::asio::ip::address> v6 = platform.resolve_dns("::1");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), v6.size());
    CPPUNIT_ASSERT(v6[0].is_v6());
    CPPUNIT_ASSERT_EQUAL(std::string("::1"), v6[0].to_string());

    // A lookup that cannot succeed is reported by throwing, as the interface
    // documents.  The name is longer than the 255 characters a DNS name may
    // have, so it is rejected as malformed rather than looked up: a name that
    // long cannot be put in a query, which keeps this case offline as well.
    // (Asserting on an ordinary unresolvable name would need a resolver.)
    const std::string too_long(300, 'a');
    CPPUNIT_ASSERT_THROW(platform.resolve_dns(too_long), std::runtime_error);
}

// ---------------------------------------------------------------------------
// PublicIpAddressSuite
// ---------------------------------------------------------------------------

// Parse an IPv4 or IPv6 address string, failing the test if it is malformed.
static boost::asio::ip::address_v4
test_v4(const char* text)
{
    boost::system::error_code ec;
    const boost::asio::ip::address_v4 addr = boost::asio::ip::make_address_v4(text, ec);
    CPPUNIT_ASSERT_MESSAGE(std::string("bad test IPv4 address: ") + text, !ec);
    return addr;
}

static boost::asio::ip::address_v6
test_v6(const char* text)
{
    boost::system::error_code ec;
    const boost::asio::ip::address_v6 addr = boost::asio::ip::make_address_v6(text, ec);
    CPPUNIT_ASSERT_MESSAGE(std::string("bad test IPv6 address: ") + text, !ec);
    return addr;
}

class PublicIpAddressSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(PublicIpAddressSuite);
    CPPUNIT_TEST(testIpv4Classification);
    CPPUNIT_TEST(testIpv6Classification);
    CPPUNIT_TEST(testCidrMatch);
    CPPUNIT_TEST(testCidrMalformed);
    CPPUNIT_TEST(testFilterDropsNonPublicAndDedupes);
    CPPUNIT_TEST(testFallbackAppendsWhenNoPublicIpv4);
    CPPUNIT_TEST(testIpifyFetchDeadline);
    CPPUNIT_TEST(testParseIpifyResponse);
    CPPUNIT_TEST(testIrcIdentityFromAddressV4);
    CPPUNIT_TEST(testIrcIdentityFromAddressV6);
    CPPUNIT_TEST(testIrcPeerFromNickRoundTripV4);
    CPPUNIT_TEST(testIrcPeerFromNickRoundTripV6);
    CPPUNIT_TEST(testIrcPeerFromNickMalformed);
    CPPUNIT_TEST(testParseAdvertiseAddr);
    CPPUNIT_TEST_SUITE_END();

public:
    void testIpv4Classification();
    void testIpv6Classification();
    void testCidrMatch();
    void testCidrMalformed();
    void testFilterDropsNonPublicAndDedupes();
    void testFallbackAppendsWhenNoPublicIpv4();
    void testIpifyFetchDeadline();
    void testParseIpifyResponse();
    void testIrcIdentityFromAddressV4();
    void testIrcIdentityFromAddressV6();
    void testIrcPeerFromNickRoundTripV4();
    void testIrcPeerFromNickRoundTripV6();
    void testIrcPeerFromNickMalformed();
    void testParseAdvertiseAddr();
};

CPPUNIT_TEST_SUITE_REGISTRATION(PublicIpAddressSuite);

void
PublicIpAddressSuite::testIpv4Classification()
{
    using dqvn::is_public_ipv4;

    // Publicly routable addresses.
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("8.8.8.8")));
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("1.1.1.1")));
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("93.184.216.34")));
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("128.1.2.3")));

    // Just outside each excluded range stays public.
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("172.32.0.1")));       // past 172.16.0.0/12
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("192.169.0.1")));      // past 192.168.0.0/16
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("100.128.0.1")));      // past 100.64.0.0/10

    // Non-public ranges.
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("0.0.0.0")));          // unspecified
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("0.1.2.3")));          // 0.0.0.0/8
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("10.0.0.1")));         // 10.0.0.0/8
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("172.16.0.1")));       // 172.16.0.0/12
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("172.31.255.255")));   // 172.16.0.0/12
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("192.168.1.5")));      // 192.168.0.0/16
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("100.64.0.1")));       // 100.64.0.0/10
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("169.254.1.1")));      // 169.254.0.0/16
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("127.0.0.1")));        // loopback
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("127.255.255.254")));  // loopback
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("192.0.0.1")));        // 192.0.0.0/24
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("192.0.2.1")));        // TEST-NET-1
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("192.88.99.1")));      // deprecated 6to4 relay
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("198.18.0.1")));       // 198.18.0.0/15
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("198.51.100.7")));     // TEST-NET-2
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("203.0.113.7")));      // TEST-NET-3
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("224.0.0.1")));        // multicast
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("239.255.255.255")));  // multicast
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("240.0.0.1")));        // 240.0.0.0/4
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("255.255.255.255")));  // limited broadcast
}

void
PublicIpAddressSuite::testIpv6Classification()
{
    using dqvn::is_public_ipv6;

    // Publicly routable addresses.
    CPPUNIT_ASSERT(is_public_ipv6(test_v6("2606:4700:4700::1111")));
    CPPUNIT_ASSERT(is_public_ipv6(test_v6("2001:4860:4860::8888")));
    CPPUNIT_ASSERT(is_public_ipv6(test_v6("2a00:1450:4001::1")));

    // Non-public ranges.
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("::")));               // unspecified
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("::1")));              // loopback
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("::8.8.8.8")));        // v4-compatible
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("::ffff:8.8.8.8")));   // v4-mapped
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("fe80::1")));          // link-local
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("fec0::1")));          // site-local
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("fc00::1")));          // unique-local
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("fd00::1")));          // unique-local
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("ff02::1")));          // multicast
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("64:ff9b::1")));       // NAT64 prefix
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("100::1")));           // discard-only
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("2001:db8::1")));      // documentation
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("3fff::1")));          // documentation
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("2001:10::1")));       // ORCHID
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("2001:20::1")));       // ORCHID
}

void
PublicIpAddressSuite::testCidrMatch()
{
    using dqvn::address_in_range;

    // IPv4 ranges: inside, outside, and at the boundaries.
    CPPUNIT_ASSERT(address_in_range(test_v4("10.0.0.1"), "10.0.0.0/8"));
    CPPUNIT_ASSERT(address_in_range(test_v4("10.255.255.255"), "10.0.0.0/8"));
    CPPUNIT_ASSERT(!address_in_range(test_v4("11.0.0.1"), "10.0.0.0/8"));
    CPPUNIT_ASSERT(address_in_range(test_v4("172.31.255.255"), "172.16.0.0/12"));
    CPPUNIT_ASSERT(!address_in_range(test_v4("172.32.0.1"), "172.16.0.0/12"));

    // Host bits in the base are ignored: "192.168.1.5/24" is 192.168.1.0/24.
    CPPUNIT_ASSERT(address_in_range(test_v4("192.168.1.200"), "192.168.1.5/24"));

    // A /32 matches only that one host; a /0 matches the whole family.
    CPPUNIT_ASSERT(address_in_range(test_v4("8.8.8.8"), "8.8.8.8/32"));
    CPPUNIT_ASSERT(!address_in_range(test_v4("8.8.8.9"), "8.8.8.8/32"));
    CPPUNIT_ASSERT(address_in_range(test_v4("192.168.1.1"), "0.0.0.0/0"));

    // A v4 address never matches a v6 range.
    CPPUNIT_ASSERT(!address_in_range(test_v4("8.8.8.8"), "fe80::/64"));

    // IPv6 ranges: inside, outside, and at the boundaries.
    CPPUNIT_ASSERT(address_in_range(test_v6("fe80::1"), "fe80::/64"));
    CPPUNIT_ASSERT(address_in_range(test_v6("fe80::ffff"), "fe80::/10"));
    CPPUNIT_ASSERT(!address_in_range(test_v6("fec0::1"), "fe80::/64"));
    CPPUNIT_ASSERT(address_in_range(test_v6("2001:db8:1:2:3:4:5:6"), "2001:db8::/32"));
    CPPUNIT_ASSERT(!address_in_range(test_v6("2001:db9::1"), "2001:db8::/32"));
    CPPUNIT_ASSERT(address_in_range(test_v6("2001:10::1"), "2001:10::/28"));
    CPPUNIT_ASSERT(!address_in_range(test_v6("2001:1100::1"), "2001:10::/28"));

    // A /128 matches only that one host; a /0 matches the whole family.
    CPPUNIT_ASSERT(address_in_range(test_v6("::1"), "::1/128"));
    CPPUNIT_ASSERT(!address_in_range(test_v6("::2"), "::1/128"));
    CPPUNIT_ASSERT(address_in_range(test_v6("::1"), "::/0"));

    // A v6 address never matches a v4 range.
    CPPUNIT_ASSERT(!address_in_range(test_v6("::1"), "10.0.0.0/8"));
}

void
PublicIpAddressSuite::testCidrMalformed()
{
    using dqvn::address_in_range;
    const boost::asio::ip::address_v4 addr = test_v4("8.8.8.8");

    CPPUNIT_ASSERT_THROW(address_in_range(addr, ""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(address_in_range(addr, "10.0.0.0"), std::invalid_argument);       // no prefix
    CPPUNIT_ASSERT_THROW(address_in_range(addr, "not-an-address/8"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(address_in_range(addr, "10.0.0.0/33"), std::invalid_argument);    // > 32 bits
    CPPUNIT_ASSERT_THROW(address_in_range(addr, "10.0.0.0/-1"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(address_in_range(addr, "10.0.0.0/x"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(address_in_range(test_v6("fe80::1"), "fe80::/129"),
                         std::invalid_argument);   // > 128 bits
    CPPUNIT_ASSERT_THROW(address_in_range(test_v6("fe80::1"), "fe80::/"),
                         std::invalid_argument);   // empty prefix
}

void
PublicIpAddressSuite::testFilterDropsNonPublicAndDedupes()
{
    bool fetch_called = false;
    const dqvn::IpifyFetch fetch = [&]() {
        fetch_called = true;
        return std::string("8.8.4.4");
    };

    const std::vector<std::string> input = {
        "127.0.0.1",                 // loopback
        "192.168.1.5",               // private
        "fe80::1",                   // link-local
        "fd00::1",                   // unique-local
        "8.8.8.8",                   // public v4
        "2001:4860:4860::8888",      // public v6
        "8.8.8.8",                   // duplicate
        "224.0.0.1",                 // multicast
    };
    const std::vector<std::string> result = dqvn::public_addresses_from(input, fetch);

    // A public IPv4 is present, so the fallback must not run.
    CPPUNIT_ASSERT(!fetch_called);
    // Only the two public addresses remain, in input order, deduplicated.
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), result.size());
    CPPUNIT_ASSERT_EQUAL(std::string("8.8.8.8"), result[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("2001:4860:4860::8888"), result[1]);
}

void
PublicIpAddressSuite::testFallbackAppendsWhenNoPublicIpv4()
{
    bool fetch_called = false;
    const dqvn::IpifyFetch fetch = [&]() {
        fetch_called = true;
        return std::string("8.8.4.4");
    };

    // Only non-public and IPv6 addresses: no public IPv4 on any interface, so
    // the ipify lookup must run and its result be appended.
    const std::vector<std::string> input = {
        "192.168.1.5",
        "fd00::1",
        "2001:4860:4860::8888",
    };
    const std::vector<std::string> result = dqvn::public_addresses_from(input, fetch);
    CPPUNIT_ASSERT(fetch_called);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), result.size());
    CPPUNIT_ASSERT_EQUAL(std::string("2001:4860:4860::8888"), result[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("8.8.4.4"), result[1]);

    // With no addresses at all, the fallback still supplies a public IPv4.
    bool empty_fetch_called = false;
    const dqvn::IpifyFetch empty_fetch = [&]() {
        empty_fetch_called = true;
        return std::string("8.8.8.8");
    };
    const std::vector<std::string> empty_result = dqvn::public_addresses_from({}, empty_fetch);
    CPPUNIT_ASSERT(empty_fetch_called);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), empty_result.size());
    CPPUNIT_ASSERT_EQUAL(std::string("8.8.8.8"), empty_result[0]);
}

void
PublicIpAddressSuite::testParseIpifyResponse()
{
    // The body is a bare IPv4 address; Boost.Beast has already stripped the
    // HTTP header block by the time parse_ipify_response() sees it.
    CPPUNIT_ASSERT_EQUAL(std::string("8.8.8.8"), dqvn::parse_ipify_response("8.8.8.8\r\n"));
    CPPUNIT_ASSERT_EQUAL(std::string("1.2.3.4"), dqvn::parse_ipify_response("1.2.3.4\n"));
    CPPUNIT_ASSERT_EQUAL(std::string("1.2.3.4"), dqvn::parse_ipify_response("  1.2.3.4  "));

    // The body must be a single valid IPv4 address.
    CPPUNIT_ASSERT_THROW(dqvn::parse_ipify_response(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::parse_ipify_response("not-an-ip"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::parse_ipify_response("8.8.8.8 8.8.4.4"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::parse_ipify_response("1.2.3.4.5"), std::invalid_argument);
}

void
PublicIpAddressSuite::testIrcIdentityFromAddressV4()
{
    // The example from the design: 127.0.0.1:16230.  Loopback is not a public
    // address, but the encoding is the same as for a public one.
    const dqvn::IrcIdentity id =
        dqvn::irc_identity_from_address(test_v4("127.0.0.1"), 16230);
    CPPUNIT_ASSERT_EQUAL(std::string("__fwAAAT9m"), id.nick);
    CPPUNIT_ASSERT_EQUAL(std::string("fwAAAT9m"), id.username);

    // A public address and the default IRC port: 8.8.8.8:6667.
    const dqvn::IrcIdentity id2 =
        dqvn::irc_identity_from_address(test_v4("8.8.8.8"), 6667);
    CPPUNIT_ASSERT_EQUAL(std::string("__CAgICBoL"), id2.nick);
    CPPUNIT_ASSERT_EQUAL(std::string("CAgICBoL"), id2.username);

    // The IPv4 username is the nick body: the address+port value, minus the
    // two underscore prefixes.
    CPPUNIT_ASSERT_EQUAL(id.username.size() + 2, id.nick.size());
}

void
PublicIpAddressSuite::testIrcIdentityFromAddressV6()
{
    // The example from the design: [::1]:16230.
    const dqvn::IrcIdentity id =
        dqvn::irc_identity_from_address(test_v6("::1"), 16230);
    CPPUNIT_ASSERT_EQUAL(std::string("__AAAAAAAAAAAAAAAAAAAAAT9m"), id.nick);
    CPPUNIT_ASSERT_EQUAL(std::string("AAAAAT9m"), id.username);

    // A public IPv6 address with a nonzero low 32 bits, so the username
    // exercises the low-32-bits-plus-port path: 2606:4700:4700::1111:9999.
    const dqvn::IrcIdentity id2 =
        dqvn::irc_identity_from_address(test_v6("2606:4700:4700::1111"), 9999);
    CPPUNIT_ASSERT_EQUAL(std::string("__JgZHAEcAAAAAAAAAAAAREScP"), id2.nick);
    CPPUNIT_ASSERT_EQUAL(std::string("AAAREScP"), id2.username);

    // The IPv6 username is shorter than the nick body (low 32 bits plus the
    // port, not the whole 128-bit address).
    CPPUNIT_ASSERT(id.username.size() < id.nick.size());
}

void
PublicIpAddressSuite::testIrcPeerFromNickRoundTripV4()
{
    // Encode then decode restores the original address and port for IPv4.
    const uint16_t ports[] = {1, 16230, 6667, 65535};
    for (uint16_t port : ports) {
        const dqvn::IrcIdentity id =
            dqvn::irc_identity_from_address(test_v4("127.0.0.1"), port);
        const dqvn::Peer peer = dqvn::irc_peer_from_nick(id.nick);
        CPPUNIT_ASSERT(peer.address.is_v4());
        CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"), peer.address.to_string());
        CPPUNIT_ASSERT_EQUAL(port, peer.port);
    }

    // The golden value from the encoder test: 8.8.8.8:6667.
    const dqvn::Peer peer = dqvn::irc_peer_from_nick("__CAgICBoL");
    CPPUNIT_ASSERT(peer.address.is_v4());
    CPPUNIT_ASSERT_EQUAL(std::string("8.8.8.8"), peer.address.to_string());
    CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(6667), peer.port);
}

void
PublicIpAddressSuite::testIrcPeerFromNickRoundTripV6()
{
    // Encode then decode restores the original address and port for IPv6.
    const uint16_t ports[] = {1, 16230, 9999, 65535};
    for (uint16_t port : ports) {
        const dqvn::IrcIdentity id =
            dqvn::irc_identity_from_address(test_v6("2606:4700:4700::1111"), port);
        const dqvn::Peer peer = dqvn::irc_peer_from_nick(id.nick);
        CPPUNIT_ASSERT(peer.address.is_v6());
        CPPUNIT_ASSERT_EQUAL(std::string("2606:4700:4700::1111"),
                             peer.address.to_string());
        CPPUNIT_ASSERT_EQUAL(port, peer.port);
    }

    // The golden value from the encoder test: 2606:4700:4700::1111:9999.
    const dqvn::Peer peer = dqvn::irc_peer_from_nick("__JgZHAEcAAAAAAAAAAAAREScP");
    CPPUNIT_ASSERT(peer.address.is_v6());
    CPPUNIT_ASSERT_EQUAL(std::string("2606:4700:4700::1111"),
                         peer.address.to_string());
    CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(9999), peer.port);
}

void
PublicIpAddressSuite::testIrcPeerFromNickMalformed()
{
    // A nick that is not a discovery nick: missing, short, or wrong prefix.
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("fwAAAT9m"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("_fwAAAT9m"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("__"), std::invalid_argument);

    // The body must be valid base64url.
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("__!!!!"), std::invalid_argument);

    // The decoded body must be 6 (IPv4 + port) or 18 (IPv6 + port) bytes.
    // "AAAAAAA" is 7 base64url chars decoding to 5 zero bytes; the 16-char
    // body decodes to 12 zero bytes.
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("__AAAAAAA"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("__AAAAAAAAAAAAAAAA"),
                         std::invalid_argument);

    // A decoded port of 0 names no reachable peer, so it is refused like the
    // "address:0" parse_advertise_addr() rejects: "fwAAAQAA" is 127.0.0.1 with
    // port 0, and the 24-char all-zero body is "::" with port 0.
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("__fwAAAQAA"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("__AAAAAAAAAAAAAAAAAAAAAAAA"),
                         std::invalid_argument);
}

void
PublicIpAddressSuite::testParseAdvertiseAddr()
{
    // Valid forms: a bare IPv4 and a bracketed IPv6, each with a port.
    {
        const std::optional<dqvn::Peer> peer =
            dqvn::parse_advertise_addr("1.2.3.4:16230");
        CPPUNIT_ASSERT(peer.has_value());
        CPPUNIT_ASSERT(peer->address.is_v4());
        CPPUNIT_ASSERT_EQUAL(std::string("1.2.3.4"), peer->address.to_string());
        CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(16230), peer->port);
    }
    {
        const std::optional<dqvn::Peer> peer =
            dqvn::parse_advertise_addr("[2001::1]:16230");
        CPPUNIT_ASSERT(peer.has_value());
        CPPUNIT_ASSERT(peer->address.is_v6());
        CPPUNIT_ASSERT_EQUAL(std::string("2001::1"), peer->address.to_string());
        CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(16230), peer->port);
    }
    {
        // A distinct port, as a NAT/port-forwarding case would configure.
        const std::optional<dqvn::Peer> peer =
            dqvn::parse_advertise_addr("[2001:db8::1]:16240");
        CPPUNIT_ASSERT(peer.has_value());
        CPPUNIT_ASSERT_EQUAL(std::string("2001:db8::1"), peer->address.to_string());
        CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(16240), peer->port);
    }
    {
        // The port range is 1..65535 inclusive at both ends.
        const std::optional<dqvn::Peer> min_port =
            dqvn::parse_advertise_addr("1.2.3.4:1");
        CPPUNIT_ASSERT(min_port.has_value());
        CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(1), min_port->port);
        const std::optional<dqvn::Peer> max_port =
            dqvn::parse_advertise_addr("1.2.3.4:65535");
        CPPUNIT_ASSERT(max_port.has_value());
        CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(65535), max_port->port);
    }

    // Malformed forms all come back empty.
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4").has_value());        // no port
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4:0").has_value());      // port 0
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4:65536").has_value());  // one past max
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4:70000").has_value());  // far past max
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4:16x30").has_value());  // non-digit
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4:16230 ").has_value()); // trailing junk
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("").has_value());               // empty
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr(":16230").has_value());         // empty host
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4:").has_value());       // empty port
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("not-an-address:16230").has_value());

    // IPv6 must be bracketed; unbracketed and half-bracketed forms are
    // rejected.
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("2001:db8::1:16230").has_value());
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("[2001:db8::1:16230").has_value()); // no ']'
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("[2001:db8::1]16230").has_value()); // no ':' after ']'
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("[]:16230").has_value());           // empty brackets
}
// The ipify lookup is bounded.  It is a synchronous DNS resolve plus an HTTP
// GET, and it runs on the caller's thread -- the node's only thread -- so a
// lookup that cannot finish (a host with slow or unreachable DNS) must not
// hold the caller up past the deadline.
void
PublicIpAddressSuite::testIpifyFetchDeadline()
{
    // A lookup that never finishes.
    const dqvn::IpifyFetch stuck = []() {
        std::this_thread::sleep_for(std::chrono::seconds(30));
        return std::string("8.8.4.4");
    };

    const auto start = std::chrono::steady_clock::now();
    CPPUNIT_ASSERT_THROW(
        dqvn::public_addresses_from({}, stuck, std::chrono::milliseconds(100)),
        std::runtime_error);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    CPPUNIT_ASSERT_MESSAGE("the lookup was not bounded by its deadline",
                           elapsed < std::chrono::seconds(5));

    // A lookup that finishes within the deadline is still used.
    const dqvn::IpifyFetch quick = []() { return std::string("8.8.4.4"); };
    const std::vector<std::string> result =
        dqvn::public_addresses_from({}, quick, std::chrono::milliseconds(3000));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), result.size());
    CPPUNIT_ASSERT_EQUAL(std::string("8.8.4.4"), result[0]);

    // A lookup that fails is still reported as a failure, not as a timeout.
    const dqvn::IpifyFetch failing = []() -> std::string {
        throw std::runtime_error("lookup failed");
    };
    CPPUNIT_ASSERT_THROW(
        dqvn::public_addresses_from({}, failing, std::chrono::milliseconds(3000)),
        std::runtime_error);

    // The default deadline is three seconds.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::chrono::milliseconds::rep>(3000),
                         dqvn::kIpifyFetchDeadline.count());
}
