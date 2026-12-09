// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Connection capacity (node.maxNodes / node.maxClients), duplicate node id
// resolution, and which messages a node relays.

#include "test_node_common.h"

#include <chrono>
#include <iostream>
#include <sstream>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

// ---------------------------------------------------------------------------
// CapacitySuite: node.maxNodes / node.maxClients enforcement
// ---------------------------------------------------------------------------
// The listener accepts every TCP connection, because the peer's type is not
// known until it sends a hello.  Each PeerConnection applies the per-type
// limit once the hello identifies a node or a client, answering an
// over-capacity peer with error_v1 (ERR_TOO_MANY_NODES / ERR_TOO_MANY_CLIENTS)
// and a goodbye_v1 with shouldReconnect=false.  Connections of the other type
// keep being accepted, and a disconnect frees capacity again.
//
// node.maxNodes bounds the established node connections as a whole, inbound
// and outbound, so the outbound dialer and the hello-time gate must agree on
// the same total; the last test here covers that accounting.
class CapacitySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(CapacitySuite);
    CPPUNIT_TEST(testNodeCapRejectsExtraNodeButAcceptsClient);
    CPPUNIT_TEST(testClientCapRejectsExtraClientButAcceptsNode);
    CPPUNIT_TEST(testNodeCapacityReclaimedAfterDisconnect);
    CPPUNIT_TEST(testClientCapacityReclaimedAfterDisconnect);
    CPPUNIT_TEST(testOutboundConnectionsCountTowardMaxNodesOnce);
    CPPUNIT_TEST(testInFlightDialsCountTowardMaxNodes);
    CPPUNIT_TEST(testOutboundDisconnectReleasesCapacityAndRefills);
    CPPUNIT_TEST(testExhaustedPeerCacheKeepsNodeRunning);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeCapRejectsExtraNodeButAcceptsClient()
    {
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 1, 1);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The first node connection fills maxNodes=1.
        TcpClient node1(AF_INET, kTestPort);
        answer_hello(node1, "nodeHello_v1");
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1", 3000));

        // A second node connection is over capacity: error_v1 then goodbye_v1,
        // and the goodbye must tell the peer not to reconnect.
        TcpClient node2(AF_INET, kTestPort);
        answer_hello(node2, "nodeHello_v1");
        nlohmann::json err_payload;
        nlohmann::json goodbye_payload;
        try {
            const auto both = recv_error_and_goodbye_payloads(node2);
            err_payload = both.first;
            goodbye_payload = both.second;
        } catch (const std::exception& e) {
            CPPUNIT_FAIL(std::string("expected error_v1+goodbye_v1, got: ")
                         + e.what());
        }
        CPPUNIT_ASSERT_EQUAL(204, err_payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT_EQUAL(false,
                             goodbye_payload.at("shouldReconnect").get<bool>());

        // A client connection is still accepted while the node limit is full.
        TcpClient client1(AF_INET, kTestPort);
        answer_hello(client1, "clientHello_v1");
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (clientHello_v1", 3000));

        node1.close();
        node2.close();
        client1.close();
        proc.stop(2000);
    }

    void testClientCapRejectsExtraClientButAcceptsNode()
    {
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 1, 1);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The first client connection fills maxClients=1.
        TcpClient client1(AF_INET, kTestPort);
        answer_hello(client1, "clientHello_v1");
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (clientHello_v1", 3000));

        // A second client connection is over capacity.
        TcpClient client2(AF_INET, kTestPort);
        answer_hello(client2, "clientHello_v1");
        nlohmann::json err_payload;
        nlohmann::json goodbye_payload;
        try {
            const auto both = recv_error_and_goodbye_payloads(client2);
            err_payload = both.first;
            goodbye_payload = both.second;
        } catch (const std::exception& e) {
            CPPUNIT_FAIL(std::string("expected error_v1+goodbye_v1, got: ")
                         + e.what());
        }
        CPPUNIT_ASSERT_EQUAL(205, err_payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT_EQUAL(false,
                             goodbye_payload.at("shouldReconnect").get<bool>());

        // A node connection is still accepted while the client limit is full.
        TcpClient node1(AF_INET, kTestPort);
        answer_hello(node1, "nodeHello_v1");
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1", 3000));

        client1.close();
        client2.close();
        node1.close();
        proc.stop(2000);
    }

    void testNodeCapacityReclaimedAfterDisconnect()
    {
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 1, 1);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        const std::string established = "hello_wait -> established (nodeHello_v1";

        // First node connection fills the single node slot.
        TcpClient node1(AF_INET, kTestPort);
        answer_hello(node1, "nodeHello_v1");
        CPPUNIT_ASSERT(wait_for_output_count(proc, established, 1, 3000));

        // Second node connection is rejected.
        TcpClient node2(AF_INET, kTestPort);
        answer_hello(node2, "nodeHello_v1");
        const auto rejected = recv_error_and_goodbye_payloads(node2);
        CPPUNIT_ASSERT_EQUAL(204, rejected.first.at("errorNum").get<int>());

        // Disconnect the first node.  The node logs one close for the rejected
        // connection and one for node1, so the second is the reclaimed slot.
        node1.close();
        CPPUNIT_ASSERT(wait_for_output_count(proc, ": closed", 2, 3000));

        // A fresh node connection now fits: a second established transition.
        TcpClient node3(AF_INET, kTestPort);
        answer_hello(node3, "nodeHello_v1");
        CPPUNIT_ASSERT_MESSAGE(
            "node did not accept a new node connection after a disconnect",
            wait_for_output_count(proc, established, 2, 3000));

        node2.close();
        node3.close();
        proc.stop(2000);
    }

    void testClientCapacityReclaimedAfterDisconnect()
    {
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 1, 1);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        const std::string established =
            "hello_wait -> established (clientHello_v1";

        // First client connection fills the single client slot.
        TcpClient client1(AF_INET, kTestPort);
        answer_hello(client1, "clientHello_v1");
        CPPUNIT_ASSERT(wait_for_output_count(proc, established, 1, 3000));

        // Second client connection is rejected.
        TcpClient client2(AF_INET, kTestPort);
        answer_hello(client2, "clientHello_v1");
        const auto rejected = recv_error_and_goodbye_payloads(client2);
        CPPUNIT_ASSERT_EQUAL(205, rejected.first.at("errorNum").get<int>());

        // Disconnect the first client; the node logs both closes, freeing the
        // slot (and cleaning up the client's subscription runtime state).
        client1.close();
        CPPUNIT_ASSERT(wait_for_output_count(proc, ": closed", 2, 3000));

        // A fresh client connection now fits.
        TcpClient client3(AF_INET, kTestPort);
        answer_hello(client3, "clientHello_v1");
        CPPUNIT_ASSERT_MESSAGE(
            "node did not accept a new client connection after a disconnect",
            wait_for_output_count(proc, established, 2, 3000));

        client2.close();
        client3.close();
        proc.stop(2000);
    }

    // A node's outbound connections count toward maxNodes exactly once.  The
    // node dials two cached fake peers and both establish, so with maxNodes=3
    // one slot is still free.  The selection pass must therefore report those
    // two connections once, from the single shared count -- not once from the
    // tracked connection list and again from the outbound manager's own handle
    // list, which would read 4/3, declare the node full, and leave slots idle.
    void testOutboundConnectionsCountTowardMaxNodesOnce()
    {
        const uint16_t fake_a_port = pick_free_port();
        const uint16_t fake_b_port = pick_free_port();
        FakePeerServer peer_a(fake_a_port);
        FakePeerServer peer_b(fake_b_port);

        // Seed the node's peer cache with both fake peers so it dials them.
        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [\n"
                   "  { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(fake_a_port) + " },\n"
                   "  { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(fake_b_port) + " }\n"
                   "] }\n");

        // A short selection interval, so the periodic selection pass fires
        // inside the test; the default (300s) never would.  One second is
        // enough: the pass it triggers is the only one the test waits on, and
        // the test costs at least that interval.
        const std::string config_path = write_capacity_config(home, 3, 4, 1);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The node dials both peers.  The connecting side reads the peer's
        // hello before sending its own, so each fake peer sends its hello
        // first and then reads the node's reply.  The two peers present
        // distinct ids and keys: one id on both connections would be resolved
        // as a duplicate pair rather than counted as two.
        const auto peer_b_key = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());

        CPPUNIT_ASSERT_MESSAGE("node did not dial the first seeded peer",
                               peer_a.accept_one(5000));
        peer_a.send_all(make_node_hello_as("N_fakenodea", test_keypair()) + "\n");
        CPPUNIT_ASSERT(contains(peer_a.recv_line(5000), "nodeHello_v1"));

        CPPUNIT_ASSERT_MESSAGE("node did not dial the second seeded peer",
                               peer_b.accept_one(5000));
        peer_b.send_all(make_node_hello_as("N_fakenodeb", peer_b_key) + "\n");
        CPPUNIT_ASSERT(contains(peer_b.recv_line(5000), "nodeHello_v1"));

        // Both outbound connections establish and are tracked.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "established outbound connection to 127.0.0.1:"
                + std::to_string(fake_a_port), 5000));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "established outbound connection to 127.0.0.1:"
                + std::to_string(fake_b_port), 5000));

        // Two established node connections out of three: one slot free.  The
        // next selection pass reports the honest total.  Counting the outbound
        // connections twice would show 4/3 here (and log "at capacity").
        CPPUNIT_ASSERT_MESSAGE(
            "outbound connections were counted twice against maxNodes",
            proc.wait_for_output("2/3 node connection slots used, 1 available",
                                 10000));
        CPPUNIT_ASSERT_MESSAGE("node declared itself full with a free slot",
                               !contains(proc.err(), "at capacity"));

        // With the single free slot and no peer left to fill it, selection
        // settles rather than dialing again.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "no eligible peers to connect to", 3000));

        peer_a.close();
        peer_b.close();
        proc.stop(2000);
    }

    // A dial in flight occupies its slot.  maxNodes bounds the node
    // connections the node holds, not only the established ones: a dial that
    // is still connecting or waiting for a hello already holds the slot it
    // will use.  Counting only established connections made every selection
    // pass see maxNodes free slots and start that many more dials, so a cache
    // of peers that accept TCP but never answer the hello opened a socket per
    // pass until the cache was exhausted.  Here maxNodes=2 and five such
    // peers: the node must dial exactly two, then report itself at capacity.
    void testInFlightDialsCountTowardMaxNodes()
    {
        // Five peers that accept the TCP connection and then say nothing, so
        // every dial stays in flight (hello_wait) for the whole test.
        std::vector<std::unique_ptr<FakePeerServer>> peers;
        std::string cache = "{ \"test\": [";
        for (int i = 0; i < 5; ++i) {
            const uint16_t port = pick_free_port();
            peers.push_back(std::make_unique<FakePeerServer>(port));
            if (i > 0)
                cache += ", ";
            cache += "{ \"address\": \"127.0.0.1\", \"port\": "
                     + std::to_string(port) + " }";
        }
        cache += "] }\n";

        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json", cache);

        // A one-second selection interval: the second pass is the one that
        // used to dial two more peers while the first two were still
        // connecting.
        const std::string config_path = write_capacity_config(home, 2, 2, 1);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The first pass fills both slots; the next pass finds them occupied
        // by dials that have not established.
        CPPUNIT_ASSERT_MESSAGE(
            "in-flight dials were not counted against maxNodes",
            proc.wait_for_output("at capacity (2/2", 6000));

        // Exactly two peers were dialed.  The hello timeout (10s) is longer
        // than this check, so no dial has failed and freed a slot yet.
        int dialed = 0;
        std::vector<FakePeerServer*> dialed_peers;
        for (const auto& peer : peers) {
            if (peer->accept_one(200)) {
                ++dialed;
                dialed_peers.push_back(peer.get());
            }
        }
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "the node dialed more peers than maxNodes allows", 2, dialed);

        // A second connection queued on a peer's listener would be a second
        // attempt to the same peer, which the manager must never start.
        for (FakePeerServer* peer : dialed_peers) {
            CPPUNIT_ASSERT_MESSAGE("the node dialed one peer twice",
                                   !peer->accept_one(200));
        }

        for (const auto& peer : peers)
            peer->close();
        proc.stop(2000);
    }

    // An outbound connection that drops releases the capacity it held: the
    // node drops the handle, closes the tracked slot, and refills the slot.
    // maxNodes=1 and the default 300s selection interval make the disconnect
    // the only thing that can free and reuse the slot, so a second dial to the
    // same peer proves the capacity was reclaimed.
    // A node whose cached peers are all unreachable must not fall over.  The
    // outbound manager reports the exhausted cache through its handler rather
    // than throwing: an exception escapes the io_context handler that raised
    // it and takes the process down (this used to exit the node with "node
    // failed to start: no peers to try" moments after startup).
    void testExhaustedPeerCacheKeepsNodeRunning()
    {
        // A cache entry nothing listens on: every attempt is refused, so the
        // manager runs out of candidates.
        const uint16_t dead_port = pick_free_port();
        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(dead_port) + " } ] }\n");

        const std::string config_path = write_capacity_config(home, 8, 8);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The dials fail and the cache is exhausted: reported, not thrown.
        CPPUNIT_ASSERT(proc.wait_for_output("no peers left to try", 10000));

        // Still running, and still serving: a client can reach it and
        // complete the handshake.
        CPPUNIT_ASSERT_MESSAGE("the node exited on an exhausted peer cache",
                               proc.running());
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(contains(client.recv_line(), "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        client.close();
        proc.stop(2000);
    }

    void testOutboundDisconnectReleasesCapacityAndRefills()
    {
        const uint16_t fake_port = pick_free_port();
        FakePeerServer peer(fake_port);

        // Seed the peer cache with the single fake peer.
        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(fake_port) + " } ] }\n");

        const std::string config_path = write_capacity_config(home, 1, 1);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        const std::string established =
            "established outbound connection to 127.0.0.1:"
                + std::to_string(fake_port);

        // The node dials the seeded peer and the connection establishes,
        // filling the single node slot.
        CPPUNIT_ASSERT_MESSAGE("node did not dial the seeded peer",
                               peer.accept_one(5000));
        peer.send_all(make_node_hello_as("N_fakenodea", test_keypair()) + "\n");
        CPPUNIT_ASSERT(contains(peer.recv_line(5000), "nodeHello_v1"));
        CPPUNIT_ASSERT(wait_for_output_count(proc, established, 1, 5000));

        // The peer drops the connection.  Its listener stays open.
        peer.close();

        // The node notices the drop, closes the slot, and -- the slot now
        // being free -- dials the peer again.
        CPPUNIT_ASSERT(proc.wait_for_output("ended:", 5000));
        CPPUNIT_ASSERT_MESSAGE(
            "node did not refill the slot freed by the dropped connection",
            peer.accept_one(5000));
        peer.send_all(make_node_hello_as("N_fakenodea", test_keypair()) + "\n");
        CPPUNIT_ASSERT(contains(peer.recv_line(5000), "nodeHello_v1"));
        CPPUNIT_ASSERT_MESSAGE(
            "second outbound connection did not establish",
            wait_for_output_count(proc, established, 2, 5000));

        peer.close();
        proc.stop(2000);
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(CapacitySuite);

// ---------------------------------------------------------------------------
// DuplicateIdSuite: duplicate node id resolution
// ---------------------------------------------------------------------------
// When a node connection becomes established while another established
// connection to the same remote node id exists (inbound or outbound), the
// newly established connection wins: the older one is torn down with a
// goodbye_v1 (shouldReconnect=false) and its tracked slot ends `closed`, so
// the socket really closes and capacity is reclaimed.

namespace
{
    // Records the steps a test reached, with the elapsed time of each, so a
    // failure can report where it happened.  Nothing is printed unless the test
    // fails.
    class StepTrace
    {
    public:
        void mark(const std::string& what)
        {
            const long long millis =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start_).count();
            text_ << "  +" << millis << "ms  " << what << "\n";
        }

        std::string str() const
        {
            return text_.str();
        }

    private:
        std::chrono::steady_clock::time_point start_ =
            std::chrono::steady_clock::now();
        std::ostringstream text_;
    };

    // Enough of the end of a captured stream to explain a failure without
    // dumping an arbitrarily long debug log.
    std::string
    captured_tail(const std::string& text, std::size_t max_chars = 65536)
    {
        if (text.size() <= max_chars)
            return text;
        return "... (earlier output truncated) ...\n" +
               text.substr(text.size() - max_chars);
    }

    // A one-line description of a wire frame for the step trace.
    std::string
    frame_summary(const std::string& frame)
    {
        try {
            const nlohmann::json hdr = nlohmann::json::parse(frame);
            return hdr.value("msgType", std::string("?")) + " "
                   + hdr.value("msgId", std::string("?")) + " ("
                   + std::to_string(frame.size()) + " bytes)";
        } catch (const std::exception&) {
            return "unparseable frame (" + std::to_string(frame.size())
                   + " bytes)";
        }
    }

    // Print a failed test's step trace and the node's captured output to
    // stdout, where the `make test` transcript shows it, then let the caller
    // rethrow so cppunit still records the failure.
    void
    dump_failure(const std::string& test_name,
                 const std::string& what,
                 const StepTrace& trace,
                 NodeProcess& proc)
    {
        // Give the node a moment to finish whatever it was writing when the
        // failure happened, so the log below includes the lines that explain
        // the failure rather than stopping just before them.
        proc.pump(500);
        std::cout << "\n[diagnostic] " << test_name << " failed: " << what << "\n"
                  << "[diagnostic] steps reached:\n"
                  << trace.str()
                  << "[diagnostic] node stdout:\n"
                  << captured_tail(proc.out())
                  << "[diagnostic] node stderr:\n"
                  << captured_tail(proc.err())
                  << std::flush;
    }
}

class DuplicateIdSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(DuplicateIdSuite);
    CPPUNIT_TEST(testInboundDuplicateIdClosesOlder);
    CPPUNIT_TEST(testOutboundDuplicateIdClosesOutbound);
    CPPUNIT_TEST_SUITE_END();

public:
    void testInboundDuplicateIdClosesOlder()
    {
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 4, 4);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        const std::string established = "hello_wait -> established (nodeHello_v1";

        // First node connection establishes and is tracked.
        TcpClient conn1(AF_INET, kTestPort);
        const std::string node_id = answer_hello(conn1, "nodeHello_v1");
        CPPUNIT_ASSERT(wait_for_output_count(proc, established, 1, 3000));

        // A second node connection presenting the same remote id: the node
        // resolves the duplicate and keeps the new connection.
        TcpClient conn2(AF_INET, kTestPort);
        answer_hello(conn2, "nodeHello_v1");
        CPPUNIT_ASSERT(proc.wait_for_output("duplicate node id", 3000));
        CPPUNIT_ASSERT(wait_for_output_count(proc, established, 2, 3000));

        // The older connection is closed with a goodbye_v1 telling the peer
        // not to reconnect.
        const nlohmann::json goodbye = recv_goodbye_payload(conn1);
        CPPUNIT_ASSERT_EQUAL(false, goodbye.at("shouldReconnect").get<bool>());
        CPPUNIT_ASSERT(contains(goodbye.at("reason").get<std::string>(),
                                "duplicate"));

        // The surviving connection is fully usable: a signed ping is answered
        // with a pong.
        dqvn::ComponentState state(kTestNodeId);
        state.set_keypair(test_keypair());
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 4242;
        dqvn::Message ping_msg(std::move(ping), state, node_id);
        conn2.send_all(ping_msg.serialize());

        const std::string pong_line = conn2.recv_line();
        CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"),
                             nlohmann::json::parse(pong_line)
                                 .at("msgType").get<std::string>());

        conn1.close();
        conn2.close();
        proc.stop(2000);
    }

    // An outbound connection the node dials (a seeded fake peer) is the older
    // duplicate once an inbound connection presents the same node id: the node
    // keeps the new inbound and closes the outbound, so inbound and outbound
    // ids are reconciled against each other.
    void testOutboundDuplicateIdClosesOutbound()
    {
        StepTrace trace;

        const uint16_t fake_port = pick_free_port();
        FakePeerServer fake(fake_port);
        trace.mark("fake peer listening on 127.0.0.1:"
                   + std::to_string(fake_port)
                   + ", test port " + std::to_string(kTestPort));

        // Seed the node's peer cache so it dials the fake peer at startup.
        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(fake_port) + " } ] }\n");

        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        trace.mark("node spawned, pid " + std::to_string(proc.pid()));

        // Any failure here -- an assertion or the socket helper throwing --
        // prints the step trace and the node's captured log to stdout, which
        // the `make test` transcript shows, and then propagates so cppunit
        // still records the failure.
        try {
            CPPUNIT_ASSERT(proc.wait_for_output(
                " port " + std::to_string(kTestPort), 3000));
            trace.mark("node logged its listening port");

            // The node dials the populated cache entry.
            CPPUNIT_ASSERT_MESSAGE("node did not dial the seeded peer",
                                   fake.accept_one(5000));
            trace.mark("fake peer accepted the node's outbound connection");

            // The connecting side waits for the listening peer's hello, so the
            // fake peer sends its nodeHello_v1 first (id kTestNodeId, the id
            // make_node_hello_with_network presents), then reads the node's reply.
            fake.send_all(make_node_hello_with_network(test_network_params(),
                                                       test_keypair()) + "\n");
            trace.mark("sent nodeHello_v1 on the outbound link; waiting for the "
                       "node's reply");
            const std::string node_hello = fake.recv_line(5000);
            trace.mark("read from the outbound link: "
                       + frame_summary(node_hello));
            CPPUNIT_ASSERT(contains(node_hello, "nodeHello_v1"));

            // The outbound connection establishes and is tracked by the node.
            CPPUNIT_ASSERT(proc.wait_for_output(
                "established outbound connection to 127.0.0.1:"
                    + std::to_string(fake_port), 5000));
            trace.mark("node logged the established outbound connection");

            // An inbound connection presenting the same node id resolves the
            // duplicate: the node keeps the new inbound and closes the outbound.
            TcpClient inbound(AF_INET, kTestPort);
            trace.mark("inbound test client connected");
            const std::string node_id = recv_node_id(inbound);
            trace.mark("read the node's nodeHello_v1 on the inbound link");
            inbound.send_line(make_node_hello_with_network(test_network_params(),
                                                           test_keypair()));
            trace.mark("sent a duplicate nodeHello_v1 on the inbound link");

            CPPUNIT_ASSERT(proc.wait_for_output("duplicate node id", 5000));
            trace.mark("node logged duplicate node id resolution");

            // The fake peer (the closed outbound link) receives a goodbye_v1.
            nlohmann::json goodbye;
            for (int i = 0; i < 8 && goodbye.is_null(); ++i) {
                trace.mark("waiting for a frame on the outbound link, iteration "
                           + std::to_string(i));
                const std::string frame = fake.recv_line(5000);
                trace.mark("outbound link frame: " + frame_summary(frame));
                const nlohmann::json hdr = nlohmann::json::parse(frame);
                if (hdr.at("msgType").get<std::string>() != "goodbye_v1")
                    continue;
                const std::vector<uint8_t> raw = dqvn::Base64::decode(
                    hdr.at("payload").get<std::string>());
                goodbye = nlohmann::json::parse(
                    std::string(reinterpret_cast<const char*>(raw.data()),
                                raw.size()));
            }
            CPPUNIT_ASSERT_MESSAGE("no goodbye_v1 on the outbound connection",
                                   !goodbye.is_null());
            CPPUNIT_ASSERT_EQUAL_MESSAGE(
                "goodbye reason: "
                    + goodbye.value("reason", std::string("<none>")),
                false, goodbye.at("shouldReconnect").get<bool>());

            // The surviving inbound connection is usable: ping answered with pong.
            dqvn::ComponentState state(kTestNodeId);
            state.set_keypair(test_keypair());
            auto ping = std::make_unique<dqvn::PingPayload>();
            ping->id = 77;
            dqvn::Message ping_msg(std::move(ping), state, node_id);
            inbound.send_all(ping_msg.serialize());
            const std::string pong_line = inbound.recv_line();
            trace.mark("read from the inbound link: "
                       + frame_summary(pong_line));
            CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"),
                                 nlohmann::json::parse(pong_line)
                                     .at("msgType").get<std::string>());

            fake.close();
            inbound.close();
            proc.stop(2000);
        } catch (const std::exception& e) {
            dump_failure(
                "DuplicateIdSuite::testOutboundDuplicateIdClosesOutbound",
                e.what(), trace, proc);
            throw;
        } catch (...) {
            dump_failure(
                "DuplicateIdSuite::testOutboundDuplicateIdClosesOutbound",
                "non-standard exception", trace, proc);
            throw;
        }
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(DuplicateIdSuite);

// ---------------------------------------------------------------------------
// RelaySuite: which messages a node forwards, and which it does not
// ---------------------------------------------------------------------------
// qsoSubmission_v1 and qsl_v1 are broadcast messages: a node forwards one it receives to
// its other node connections and never to a client connection (a client that
// subscribed to a callsign gets its QSL notice from the node's own delivery,
// not from the node-to-node flood).  They are not generated by the system yet,
// so that fan-out is exercised once they exist.
//
// subscribeReq_v1 is the opposite case: it is one-hop, addressed by the client
// to the node it is connected to, so a node answers it locally and forwards it
// to nobody.  That is testable today.
class RelaySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(RelaySuite);
    CPPUNIT_TEST(testSubscribeReqAnsweredByNodeAndNotRelayed);
    CPPUNIT_TEST(testZeroTtlRelayNotForwarded);
    CPPUNIT_TEST(testLoopedRelayNotForwarded);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSubscribeReqAnsweredByNodeAndNotRelayed();
    void testZeroTtlRelayNotForwarded();
    void testLoopedRelayNotForwarded();
};

CPPUNIT_TEST_SUITE_REGISTRATION(RelaySuite);

void
RelaySuite::testSubscribeReqAnsweredByNodeAndNotRelayed()
{
    TempConfigHome home;
    const std::string config_path = write_capacity_config(home, 8, 8);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    // The node's greeting carries its id as the frame's src, which is the
    // destination a one-hop request from this client must name.
    TcpClient client(AF_INET, kTestPort);
    const std::string hello = client.recv_line();
    CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
    const std::string node_id =
        nlohmann::json::parse(hello).at("src").get<std::string>();

    // A second node connection that must not see the request.
    TcpClient other_node(AF_INET, kTestPort);
    CPPUNIT_ASSERT(contains(other_node.recv_line(), "nodeHello_v1"));
    other_node.send_line(make_node_hello_as("N_node2", test_keypair()));

    client.send_line(make_hello_frame("clientHello_v1"));
    CPPUNIT_ASSERT(wait_for_output_count(
        proc, "hello_wait -> established", 2, 3000));

    // The client subscribes, addressing the request to the node it is
    // connected to rather than to the broadcast wildcard.
    dqvn::ComponentState state(kTestClientId);
    state.set_keypair(test_keypair());
    auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
    sub->callsigns.push_back("K2CR");
    sub->after = 0;
    dqvn::Message msg(std::move(sub), state, node_id);
    client.send_all(msg.serialize());

    // The node answers it over the same connection.
    const nlohmann::json resp = nlohmann::json::parse(client.recv_line());
    CPPUNIT_ASSERT_EQUAL(std::string("subscribeResp_v1"),
                         resp.at("msgType").get<std::string>());

    // Being one-hop, it is not forwarded to the other node connection.  The
    // wait only has to outlast the node's handling of the request it has
    // already answered, so a short one keeps the negative assertion cheap.
    bool relayed = true;
    try {
        other_node.recv_line(250);
    } catch (const std::exception&) {
        relayed = false;
    }
    CPPUNIT_ASSERT_MESSAGE(
        "subscribeReq_v1 was relayed to another node connection", !relayed);

    client.close();
    other_node.close();
    proc.stop(2000);
}

namespace
{
    // A well-formed qsoSubmission_v1 frame as a node-to-node hop carries it, with the
    // caller choosing the ttl it arrives with.  The originator signs it and
    // `relay_id` is stamped as the last seenBy hop, exactly as a node that
    // forwarded it would have left it.
    std::string make_relayed_qso_frame_with_ttl(const std::string& relay_id,
                                                int ttl)
    {
        dqvn::ComponentState origin("N_originatornode");
        origin.set_keypair(test_keypair());
        auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
        qso->matchHash = "match-hash";
        qso->revision = 1;
        qso->payload = "payload";
        qso->keypart = "keypart";
        qso->signature = "callsign-signature";
        qso->publicKeyFingerprint = dqvn_node_test::test_public_key_fingerprint();
        dqvn::Message msg(std::move(qso), origin);
        msg.prepare_for_relay(relay_id);
        // prepare_for_relay() decremented the constructor's ttl; set the exact
        // value the receiving node will see.  ttl is not part of the signature
        // input, so this does not invalidate it.
        msg.header_mutable().ttl = ttl;
        return msg.serialize();
    }

    // A relayed qsoSubmission_v1 whose seenBy already contains `already_seen`, the node
    // under test.  The frame is otherwise valid, so the only reason to drop it
    // is the routing loop.
    std::string make_looped_qso_frame(const std::string& relay_id,
                                      const std::string& already_seen)
    {
        dqvn::ComponentState origin("N_originatornode");
        origin.set_keypair(test_keypair());
        auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
        qso->matchHash = "match-hash";
        qso->revision = 1;
        qso->payload = "payload";
        qso->keypart = "keypart";
        qso->signature = "callsign-signature";
        qso->publicKeyFingerprint = dqvn_node_test::test_public_key_fingerprint();
        dqvn::Message msg(std::move(qso), origin);
        msg.prepare_for_relay(relay_id);
        // Insert the visited node before the final hop, so seenBy stays
        // well-formed (last entry is the peer handing it over) while naming a
        // node the message has already passed through.
        msg.header_mutable().seenBy.insert(
            msg.header().seenBy.end() - 1, already_seen);
        return msg.serialize();
    }
}

// A message that arrives with only one hop left must not be forwarded: after
// the node decrements ttl for this hop the value is zero, and a zero-ttl frame
// would be rejected by every receiver.  The node stays up.
void
RelaySuite::testZeroTtlRelayNotForwarded()
{
    TempConfigHome home;
    const std::string config_path = write_capacity_config(home, 8, 8);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    // The relaying peer and a second node connection that must not receive
    // the frame.
    TcpClient relay(AF_INET, kTestPort);
    CPPUNIT_ASSERT(contains(relay.recv_line(), "nodeHello_v1"));
    relay.send_line(make_node_hello_as("N_relaynode", test_keypair()));

    TcpClient observer(AF_INET, kTestPort);
    CPPUNIT_ASSERT(contains(observer.recv_line(), "nodeHello_v1"));
    observer.send_line(make_node_hello_as("N_observernode", test_keypair()));
    CPPUNIT_ASSERT(wait_for_output_count(
        proc, "hello_wait -> established", 2, 3000));

    relay.send_all(make_relayed_qso_frame_with_ttl("N_relaynode", 1));

    // The node handles the message (it logs the relay decision) but must not
    // forward it with no hops left.
    CPPUNIT_ASSERT(proc.wait_for_output("no ttl remaining", 3000));
    bool forwarded = true;
    try {
        observer.recv_line(300);
    } catch (const std::exception&) {
        forwarded = false;
    }
    CPPUNIT_ASSERT_MESSAGE("a zero-ttl message was forwarded", !forwarded);
    CPPUNIT_ASSERT(proc.running());

    relay.close();
    observer.close();
    proc.stop(2000);
}

// A message whose seenBy already names the node has travelled a loop.  Loops
// are not allowed: the node drops it instead of handling or relaying it.
void
RelaySuite::testLoopedRelayNotForwarded()
{
    TempConfigHome home;
    const std::string config_path = write_capacity_config(home, 8, 8);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    TcpClient relay(AF_INET, kTestPort);
    const std::string hello = relay.recv_line();
    CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
    const std::string node_id =
        nlohmann::json::parse(hello).at("src").get<std::string>();
    relay.send_line(make_node_hello_as("N_relaynode", test_keypair()));

    TcpClient observer(AF_INET, kTestPort);
    CPPUNIT_ASSERT(contains(observer.recv_line(), "nodeHello_v1"));
    observer.send_line(make_node_hello_as("N_observernode", test_keypair()));
    CPPUNIT_ASSERT(wait_for_output_count(
        proc, "hello_wait -> established", 2, 3000));

    relay.send_all(make_looped_qso_frame("N_relaynode", node_id));

    CPPUNIT_ASSERT(proc.wait_for_output("routing loop", 3000));
    bool forwarded = true;
    try {
        observer.recv_line(300);
    } catch (const std::exception&) {
        forwarded = false;
    }
    CPPUNIT_ASSERT_MESSAGE("a looped message was forwarded", !forwarded);
    CPPUNIT_ASSERT(proc.running());

    relay.close();
    observer.close();
    proc.stop(2000);
}
