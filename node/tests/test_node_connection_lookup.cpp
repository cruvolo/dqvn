// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Connection lookup by component id (T47a, gh issue #59).
//
// The first suite is a unit test of ConnectionIndex itself: two ids resolve to
// their own handles, an unknown id resolves to nothing, a connection that has
// not identified itself is not indexed, and a close drops exactly the entry the
// closing connection owns.
//
// The other two suites drive a live node over the wire, because the index is
// maintained by the connection lifecycle rather than by the lookup: an accepted
// connection is indexed when its hello establishes the peer's id and dropped
// when it leaves `established`, and a dialed connection is indexed when its
// outbound handshake completes and dropped when the link ends.  The node logs
// each index change at debug level, which is what these tests observe.

#include "test_node_common.h"

#include <ConnectionIndex.h>

#include <cppunit/extensions/HelperMacros.h>

#include <cstddef>
#include <exception>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>

namespace
{

// A handle that counts its invocations, used to prove that a lookup returned
// the handle belonging to the id it was asked for.
void
record_handle_call(const std::shared_ptr<int>& count, const dqvn::Message&)
{
    ++*count;
}

// A valid message for the handle to carry.  The unit tests only assert which
// handle ran, so the message's content is irrelevant beyond being constructible.
dqvn::Message
make_probe_message()
{
    dqvn::ComponentState state("C_indexprobe1");
    state.set_keypair(dqvn_node_test::test_keypair());
    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 1;
    return dqvn::Message(std::move(ping), state, "N_probetarget1");
}

// The number of newline-terminated lines in `text` that contain `needle`.
std::size_t
count_lines_containing(const std::string& text, const std::string& needle)
{
    std::size_t count = 0;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t eol = text.find('\n', pos);
        const std::size_t end = eol == std::string::npos ? text.size() : eol;
        if (text.substr(pos, end - pos).find(needle) != std::string::npos)
            ++count;
        if (eol == std::string::npos)
            break;
        pos = eol + 1;
    }
    return count;
}

} // namespace

using namespace dqvn_node_test;

// ---------------------------------------------------------------------------
// ConnectionIndexSuite: the index's own behavior
// ---------------------------------------------------------------------------
class ConnectionIndexSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ConnectionIndexSuite);
    CPPUNIT_TEST(testDistinctIdsResolveToTheirOwnHandle);
    CPPUNIT_TEST(testUnknownIdReturnsAnEmptyHandle);
    CPPUNIT_TEST(testEmptyIdIsNotIndexed);
    CPPUNIT_TEST(testCloseDropsTheConnection);
    CPPUNIT_TEST(testEraseReportsTheDroppedId);
    CPPUNIT_TEST(testDuplicateIdKeepsTheNewerConnection);
    CPPUNIT_TEST(testConnectionReAnnouncedUnderAnotherId);
    CPPUNIT_TEST(testEmptyHandleIsNotIndexed);
    CPPUNIT_TEST_SUITE_END();

public:
    void testDistinctIdsResolveToTheirOwnHandle()
    {
        // Each id resolves to its own connection's handle.  A lookup that
        // returned any indexed handle would call the wrong counter, so the
        // assertion is on which handle ran, not merely that one did.
        dqvn::node::ConnectionIndex index;
        auto first = std::make_shared<int>(0);
        auto second = std::make_shared<int>(0);
        index.insert("N_firstnode1", 1,
                     std::bind(&record_handle_call, first,
                               std::placeholders::_1));
        index.insert("C_secondclient1", 2,
                     std::bind(&record_handle_call, second,
                               std::placeholders::_1));
        CPPUNIT_ASSERT_EQUAL(2, static_cast<int>(index.size()));

        const dqvn::node::ConnectionHandle first_handle =
            index.find("N_firstnode1");
        const dqvn::node::ConnectionHandle second_handle =
            index.find("C_secondclient1");
        CPPUNIT_ASSERT(static_cast<bool>(first_handle));
        CPPUNIT_ASSERT(static_cast<bool>(second_handle));

        const dqvn::Message msg = make_probe_message();
        first_handle(msg);
        CPPUNIT_ASSERT_EQUAL(1, *first);
        CPPUNIT_ASSERT_EQUAL(0, *second);

        second_handle(msg);
        CPPUNIT_ASSERT_EQUAL(1, *first);
        CPPUNIT_ASSERT_EQUAL(1, *second);
    }

    void testUnknownIdReturnsAnEmptyHandle()
    {
        // Absence is an ordinary result on the read path: an unindexed id
        // yields an empty handle the caller turns into ERR_ROUTE_UNAVAIL.
        dqvn::node::ConnectionIndex index;
        auto count = std::make_shared<int>(0);
        index.insert("N_knownnode1", 1,
                     std::bind(&record_handle_call, count,
                               std::placeholders::_1));

        CPPUNIT_ASSERT(!index.find("N_unknownnode1"));
        CPPUNIT_ASSERT(!index.find(""));
        CPPUNIT_ASSERT(index.find("N_knownnode1"));
    }

    void testEmptyIdIsNotIndexed()
    {
        // A connection whose peer has not identified itself has no id to key
        // on; inserting under an empty one must not create an entry that a
        // lookup for "" would find.
        dqvn::node::ConnectionIndex index;
        auto count = std::make_shared<int>(0);
        index.insert("", 1,
                     std::bind(&record_handle_call, count,
                               std::placeholders::_1));

        CPPUNIT_ASSERT(index.empty());
        CPPUNIT_ASSERT_EQUAL(0, static_cast<int>(index.size()));
        CPPUNIT_ASSERT(!index.find(""));
    }

    void testCloseDropsTheConnection()
    {
        // The index is maintained on close: after the connection is erased,
        // its id no longer resolves.
        dqvn::node::ConnectionIndex index;
        auto count = std::make_shared<int>(0);
        index.insert("N_closing1", 7,
                     std::bind(&record_handle_call, count,
                               std::placeholders::_1));
        CPPUNIT_ASSERT(index.find("N_closing1"));

        index.erase(7);
        CPPUNIT_ASSERT(index.empty());
        CPPUNIT_ASSERT(!index.find("N_closing1"));

        // Erasing a connection that was never indexed is harmless.
        CPPUNIT_ASSERT(index.erase(7).empty());
        CPPUNIT_ASSERT(index.erase(99).empty());
        CPPUNIT_ASSERT(index.empty());
    }

    void testEraseReportsTheDroppedId()
    {
        // The callers log the id a close removed, so erase() reports the id it
        // dropped and reports nothing when there was no entry.
        dqvn::node::ConnectionIndex index;
        index.insert("N_reported1", 3,
                     std::bind(&record_handle_call, std::make_shared<int>(0),
                               std::placeholders::_1));

        CPPUNIT_ASSERT_EQUAL(std::string("N_reported1"), index.erase(3));
        CPPUNIT_ASSERT(index.erase(3).empty());
    }

    void testDuplicateIdKeepsTheNewerConnection()
    {
        // Two connections can present the same id before duplicate-id
        // resolution closes the older one.  The newer entry wins, and the older
        // connection's later close must not erase it.
        dqvn::node::ConnectionIndex index;
        auto older = std::make_shared<int>(0);
        auto newer = std::make_shared<int>(0);
        index.insert("N_dupnode1", 10,
                     std::bind(&record_handle_call, older,
                               std::placeholders::_1));
        index.insert("N_dupnode1", 11,
                     std::bind(&record_handle_call, newer,
                               std::placeholders::_1));
        CPPUNIT_ASSERT_EQUAL(1, static_cast<int>(index.size()));

        const dqvn::Message msg = make_probe_message();
        index.find("N_dupnode1")(msg);
        CPPUNIT_ASSERT_EQUAL(0, *older);
        CPPUNIT_ASSERT_EQUAL(1, *newer);

        // The older connection's close finds no entry to remove.
        CPPUNIT_ASSERT(index.erase(10).empty());
        CPPUNIT_ASSERT(index.find("N_dupnode1"));
        const dqvn::node::ConnectionHandle still_newer =
            index.find("N_dupnode1");
        still_newer(msg);
        CPPUNIT_ASSERT_EQUAL(2, *newer);
    }

    void testConnectionReAnnouncedUnderAnotherId()
    {
        // One connection announces one id.  A re-announcement under another id
        // replaces the entry rather than leaving the old id pointing at it.
        dqvn::node::ConnectionIndex index;
        auto old_count = std::make_shared<int>(0);
        auto new_count = std::make_shared<int>(0);
        index.insert("N_oldid1", 5,
                     std::bind(&record_handle_call, old_count,
                               std::placeholders::_1));
        index.insert("N_newid1", 5,
                     std::bind(&record_handle_call, new_count,
                               std::placeholders::_1));

        CPPUNIT_ASSERT_EQUAL(1, static_cast<int>(index.size()));
        CPPUNIT_ASSERT(!index.find("N_oldid1"));
        const dqvn::node::ConnectionHandle handle = index.find("N_newid1");
        CPPUNIT_ASSERT(static_cast<bool>(handle));

        const dqvn::Message msg = make_probe_message();
        handle(msg);
        CPPUNIT_ASSERT_EQUAL(0, *old_count);
        CPPUNIT_ASSERT_EQUAL(1, *new_count);
    }

    void testEmptyHandleIsNotIndexed()
    {
        // An empty handle is indistinguishable from an absent entry, so it is
        // never stored; asking for the id then reports no connection.
        dqvn::node::ConnectionIndex index;
        index.insert("N_nohandle1", 8, dqvn::node::ConnectionHandle());
        CPPUNIT_ASSERT(index.empty());
        CPPUNIT_ASSERT(!index.find("N_nohandle1"));
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(ConnectionIndexSuite);

// ---------------------------------------------------------------------------
// ConnectionIndexInboundSuite: accepted connections maintain the index
// ---------------------------------------------------------------------------
class ConnectionIndexInboundSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ConnectionIndexInboundSuite);
    CPPUNIT_TEST(testAcceptedConnectionsAreIndexedById);
    CPPUNIT_TEST_SUITE_END();

public:
    void testAcceptedConnectionsAreIndexedById()
    {
        // Two established client connections with distinct ids are indexed
        // independently; a third that never sends its hello is not indexed; and
        // closing one drops exactly its entry.
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The second client uses its own throwaway key, so the two established
        // connections are distinct in identity as well as in id.
        const auto second_key =
            std::make_shared<dqvn::crypto::Ed25519KeyPair>(
                dqvn::crypto::Ed25519KeyPair::generate());

        TcpClient first(AF_INET, kTestPort);
        CPPUNIT_ASSERT_MESSAGE("the node's hello did not arrive",
                               first.recv_line(3000).find("nodeHello_v1")
                                   != std::string::npos);
        first.send_line(make_client_hello_as("C_indexfirst1", test_keypair()));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "connection lookup: indexed C_indexfirst1 (conn ", 3000));

        TcpClient second(AF_INET, kTestPort);
        CPPUNIT_ASSERT_MESSAGE("the node's hello did not arrive",
                               second.recv_line(3000).find("nodeHello_v1")
                                   != std::string::npos);
        second.send_line(make_client_hello_as("C_indexsecond1", second_key));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "connection lookup: indexed C_indexsecond1 (conn ", 3000));

        // A connection that has not sent its hello has no id and must not be
        // indexed.  Wait until the node has accepted it, so the absence is a
        // fact about a point the node has passed rather than a race.
        TcpClient unidentified(AF_INET, kTestPort);
        CPPUNIT_ASSERT_MESSAGE("the node's hello did not arrive",
                               unidentified.recv_line(3000)
                                       .find("nodeHello_v1")
                                   != std::string::npos);
        CPPUNIT_ASSERT(wait_for_output_count(proc, ": accepted", 3, 3000));
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "an unidentified connection was indexed",
            static_cast<std::size_t>(2),
            count_lines_containing(proc.err(), "connection lookup: indexed "));

        // Closing an established connection drops exactly its entry.  The
        // node reports the id it removed, which distinguishes the two.
        first.close();
        CPPUNIT_ASSERT(proc.wait_for_output(
            "connection lookup: dropped C_indexfirst1 (conn ", 3000));
        CPPUNIT_ASSERT_MESSAGE(
            "closing one connection dropped the other",
            !contains(proc.err(), "connection lookup: dropped C_indexsecond1"));

        second.close();
        unidentified.close();
        proc.stop(2000);
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(ConnectionIndexInboundSuite);

// ---------------------------------------------------------------------------
// ConnectionIndexOutboundSuite: dialed connections maintain the index
// ---------------------------------------------------------------------------
class ConnectionIndexOutboundSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ConnectionIndexOutboundSuite);
    CPPUNIT_TEST(testDialedConnectionIsIndexedAndDropped);
    CPPUNIT_TEST_SUITE_END();

public:
    void testDialedConnectionIsIndexedAndDropped()
    {
        // A connection this node dialed is indexed once its outbound handshake
        // establishes the peer's id, and dropped when the link ends.  The node
        // only indexes a dialed connection; the fake peer is the far side and
        // never reaches the node's accepted-connection path.
        const uint16_t fake_port = pick_free_port();
        FakePeerServer peer(fake_port);

        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(fake_port) + " } ] }\n");

        JoiningThread peer_thread([&peer]() {
            if (!peer.accept_one(10000))
                return;
            peer.send_all(make_node_hello_as("N_indexpeer1",
                                             test_keypair())
                          + "\n");
            // Hold the link open until the test closes it, draining the node's
            // own hello so neither side back-pressures.
            try {
                peer.recv_line(10000);
            } catch (const std::exception&) {
            }
        });

        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        CPPUNIT_ASSERT(proc.wait_for_output(
            "connection lookup: indexed N_indexpeer1 (conn ", 10000));

        // Dropping the link drops the entry: no lookup may resolve the id to a
        // connection that can no longer forward.
        peer.close();
        CPPUNIT_ASSERT(proc.wait_for_output(
            "connection lookup: dropped N_indexpeer1 (conn ", 10000));

        peer_thread.join();
        proc.stop(2000);
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(ConnectionIndexOutboundSuite);