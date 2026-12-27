// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Tests for key identifiers, key-request route construction and the direct key
// query manager (T57a2, gh issue #108).

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <cppunit/extensions/HelperMacros.h>

#include "ComponentState.h"
#include "KeyQueryManager.h"
#include "Message.h"
#include "ProtocolErrors.h"
#include "test_message_common.h"
#include "test_support.h"

using dqvn_test::make_test_state;
using dqvn_test::test_public_key_fingerprint;
using dqvn_test::test_public_key_pem;

namespace
{

dqvn::Message
make_original(const std::string& src_id, const std::vector<std::string>& seen_by)
{
    dqvn::ComponentState state = make_test_state(src_id);
    auto payload = std::make_unique<dqvn::CallsignSigningKeyPayload>();
    payload->publicKey = test_public_key_pem();
    payload->publicKeyFingerprint = test_public_key_fingerprint();
    dqvn::Message msg(std::move(payload), state);
    msg.header_mutable().seenBy = seen_by;
    return msg;
}

struct SendSink
{
    std::vector<dqvn::Message> sent;

    bool send(const dqvn::Message& msg)
    {
        sent.push_back(msg);
        return true;
    }
};

struct ResultSink
{
    struct Event
    {
        uint64_t waiter_id = 0;
        dqvn::KeyIdentifier key;
        bool success = false;
        std::string detail;
    };

    std::vector<Event> events;

    void on_result(uint64_t waiter_id,
                   const dqvn::KeyIdentifier& key,
                   bool success,
                   const std::string& detail)
    {
        events.push_back(Event{waiter_id, key, success, detail});
    }
};

dqvn::KeyIdentifier
node_key(const std::string& id)
{
    dqvn::KeyIdentifier key;
    key.type = dqvn::KeyIdentifier::Type::node;
    key.id = id;
    return key;
}

dqvn::KeyIdentifier
client_key(const std::string& id)
{
    dqvn::KeyIdentifier key;
    key.type = dqvn::KeyIdentifier::Type::client;
    key.id = id;
    return key;
}

dqvn::KeyIdentifier
callsign_key()
{
    dqvn::KeyIdentifier key;
    key.type = dqvn::KeyIdentifier::Type::callsign;
    key.fingerprint = test_public_key_fingerprint();
    return key;
}

const dqvn::KeyReqPayload&
key_req_payload(const dqvn::Message& msg)
{
    return static_cast<const dqvn::KeyReqPayload&>(msg.payload());
}

} // namespace

class KeyQueryManagerSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(KeyQueryManagerSuite);
    CPPUNIT_TEST(testKeyIdentifierValidation);
    CPPUNIT_TEST(testKeyIdentifierMatch);
    CPPUNIT_TEST(testRouteTargetsOriginAndSeenByOwner);
    CPPUNIT_TEST(testRouteRejectsInvalidPaths);
    CPPUNIT_TEST(testDirectRouteRequestSendsCallsignKeyReq);
    CPPUNIT_TEST(testRequestSendsKeyReqAndCoalesces);
    CPPUNIT_TEST(testCallsignAndFingerprintRequests);
    CPPUNIT_TEST(testResponseNotifiesAllWaiters);
    CPPUNIT_TEST(testErrorNotifiesWaiters);
    CPPUNIT_TEST(testRequestInfoAndUnassociatedRequest);
    CPPUNIT_TEST(testUnsolicitedResponseAndError);
    CPPUNIT_TEST(testNotifyKeyAvailableByEitherIdentifier);
    CPPUNIT_TEST(testRequestExpires);
    CPPUNIT_TEST_SUITE_END();

public:
    void testKeyIdentifierValidation();
    void testKeyIdentifierMatch();
    void testRouteTargetsOriginAndSeenByOwner();
    void testRouteRejectsInvalidPaths();
    void testDirectRouteRequestSendsCallsignKeyReq();
    void testRequestSendsKeyReqAndCoalesces();
    void testCallsignAndFingerprintRequests();
    void testResponseNotifiesAllWaiters();
    void testErrorNotifiesWaiters();
    void testRequestInfoAndUnassociatedRequest();
    void testUnsolicitedResponseAndError();
    void testNotifyKeyAvailableByEitherIdentifier();
    void testRequestExpires();
};

CPPUNIT_TEST_SUITE_REGISTRATION(KeyQueryManagerSuite);

void
KeyQueryManagerSuite::testKeyIdentifierValidation()
{
    CPPUNIT_ASSERT(node_key("N_node1").is_valid());
    CPPUNIT_ASSERT(client_key("C_client1").is_valid());
    CPPUNIT_ASSERT(callsign_key().is_valid());

    dqvn::KeyIdentifier node_fp;
    node_fp.type = dqvn::KeyIdentifier::Type::node;
    node_fp.fingerprint = test_public_key_fingerprint();
    CPPUNIT_ASSERT(node_fp.is_valid());

    dqvn::KeyIdentifier node_both = node_key("N_node1");
    node_both.fingerprint = test_public_key_fingerprint();
    CPPUNIT_ASSERT(node_both.is_valid());

    dqvn::KeyIdentifier bad = node_key("N_node1");
    bad.type = dqvn::KeyIdentifier::Type::client;
    CPPUNIT_ASSERT(!bad.is_valid());
    CPPUNIT_ASSERT(!node_key("").is_valid());

    dqvn::KeyIdentifier callsign_id = callsign_key();
    callsign_id.id = "N_node1";
    CPPUNIT_ASSERT(!callsign_id.is_valid());

    dqvn::KeyIdentifier bad_fp = node_key("N_node1");
    bad_fp.fingerprint = "short";
    CPPUNIT_ASSERT(!bad_fp.is_valid());

    CPPUNIT_ASSERT_EQUAL(std::string("node"), std::string(node_key("N_a").type_token()));
    CPPUNIT_ASSERT(dqvn::KeyIdentifier::type_from_token("client")
                   == dqvn::KeyIdentifier::Type::client);
    CPPUNIT_ASSERT(!dqvn::KeyIdentifier::type_from_token("bogus").has_value());
}

void
KeyQueryManagerSuite::testKeyIdentifierMatch()
{
    const dqvn::KeyIdentifier by_id = node_key("N_node1");
    dqvn::KeyIdentifier by_fp;
    by_fp.type = dqvn::KeyIdentifier::Type::node;
    by_fp.id = "N_node1";
    by_fp.fingerprint = test_public_key_fingerprint();

    CPPUNIT_ASSERT(dqvn::key_identifiers_match(by_id, by_fp));
    CPPUNIT_ASSERT(dqvn::key_identifiers_match(by_fp, by_id));

    dqvn::KeyIdentifier other = node_key("N_node2");
    CPPUNIT_ASSERT(!dqvn::key_identifiers_match(by_id, other));
    CPPUNIT_ASSERT(!dqvn::key_identifiers_match(by_id, callsign_key()));

    dqvn::KeyIdentifier by_fp_only;
    by_fp_only.type = dqvn::KeyIdentifier::Type::node;
    by_fp_only.fingerprint = test_public_key_fingerprint();
    CPPUNIT_ASSERT(dqvn::key_identifiers_match(by_fp, by_fp_only));
}

void
KeyQueryManagerSuite::testRouteTargetsOriginAndSeenByOwner()
{
    const std::string local = "N_local1";
    const dqvn::Message original = make_original(
        "C_origin1", {"C_origin1", "N_hop1", "N_hop2"});

    const dqvn::KeyRequestRoute origin_route =
        dqvn::build_key_request_route(original, "", local);
    CPPUNIT_ASSERT(origin_route.ok());
    CPPUNIT_ASSERT_EQUAL(std::string("C_origin1"), origin_route.dest);
    CPPUNIT_ASSERT(origin_route.hops
                   == (std::vector<std::string>{"N_hop2", "N_hop1", "C_origin1"}));

    const dqvn::KeyRequestRoute owner_route =
        dqvn::build_key_request_route(original, "N_hop1", local);
    CPPUNIT_ASSERT(owner_route.ok());
    CPPUNIT_ASSERT_EQUAL(std::string("N_hop1"), owner_route.dest);
    CPPUNIT_ASSERT(owner_route.hops
                   == (std::vector<std::string>{"N_hop2", "N_hop1"}));

    const dqvn::KeyRequestRoute last_route =
        dqvn::build_key_request_route(original, "N_hop2", local);
    CPPUNIT_ASSERT(last_route.ok());
    CPPUNIT_ASSERT_EQUAL(std::string("N_hop2"), last_route.dest);
    CPPUNIT_ASSERT(last_route.hops == (std::vector<std::string>{"N_hop2"}));

    // An owner id not on the path falls back to the message origin.
    const dqvn::KeyRequestRoute elsewhere =
        dqvn::build_key_request_route(original, "N_elsewhere", local);
    CPPUNIT_ASSERT(elsewhere.ok());
    CPPUNIT_ASSERT_EQUAL(std::string("C_origin1"), elsewhere.dest);
    CPPUNIT_ASSERT(elsewhere.hops
                   == (std::vector<std::string>{"N_hop2", "N_hop1", "C_origin1"}));
}

void
KeyQueryManagerSuite::testRouteRejectsInvalidPaths()
{
    const std::string local = "N_local1";

    dqvn::Message empty = make_original("C_origin1", {});
    CPPUNIT_ASSERT(!dqvn::build_key_request_route(empty, "", local).ok());

    dqvn::Message wrong_front = make_original("C_origin1", {"C_origin2"});
    CPPUNIT_ASSERT(!dqvn::build_key_request_route(wrong_front, "", local).ok());

    dqvn::Message loop = make_original("C_origin1", {"C_origin1", "N_hop1"});
    const dqvn::KeyRequestRoute loop_route =
        dqvn::build_key_request_route(loop, "", "N_hop1");
    CPPUNIT_ASSERT(!loop_route.ok());
    CPPUNIT_ASSERT(!loop_route.error.empty());

    const dqvn::Message original =
        make_original("C_origin1", {"C_origin1", "N_hop1"});
    CPPUNIT_ASSERT(!dqvn::build_key_request_route(original, "bad", local).ok());

    std::vector<std::string> long_seen = {"C_origin1"};
    for (int i = 0; i < 31; ++i)
        long_seen.push_back("N_hop" + std::to_string(i));
    const dqvn::Message too_long = make_original("C_origin1", long_seen);
    const dqvn::KeyRequestRoute too_long_route =
        dqvn::build_key_request_route(too_long, "", local);
    CPPUNIT_ASSERT(!too_long_route.ok());
    CPPUNIT_ASSERT(too_long_route.error.find("ttl") != std::string::npos);
}

void
KeyQueryManagerSuite::testDirectRouteRequestSendsCallsignKeyReq()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink sink;
    dqvn::KeyQueryManager manager(
        io, self, std::bind(&SendSink::send, &sink, std::placeholders::_1),
        std::chrono::seconds(60));

    const dqvn::KeyRequestRoute direct =
        dqvn::build_direct_key_request_route("N_peer1", self.id());
    CPPUNIT_ASSERT(direct.ok());
    CPPUNIT_ASSERT_EQUAL(std::string("N_peer1"), direct.dest);
    CPPUNIT_ASSERT(direct.hops
                   == (std::vector<std::string>{"N_peer1"}));
    CPPUNIT_ASSERT(!dqvn::build_direct_key_request_route("bad", self.id()).ok());
    CPPUNIT_ASSERT(
        !dqvn::build_direct_key_request_route(self.id(), self.id()).ok());

    const dqvn::KeyIdentifier key = callsign_key();
    const std::string msg_id = manager.request_key_via(0, key, direct);
    CPPUNIT_ASSERT(!msg_id.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sink.sent.size());
    const dqvn::Message& req = sink.sent[0];
    CPPUNIT_ASSERT_EQUAL(std::string("keyReq_v1"), req.header().msgType);
    CPPUNIT_ASSERT_EQUAL(std::string("N_local1"), req.header().src);
    CPPUNIT_ASSERT_EQUAL(std::string("N_peer1"), req.header().dest);
    CPPUNIT_ASSERT(req.header().sourceRoute
                   == (std::vector<std::string>{"N_peer1"}));
    const auto& payload = key_req_payload(req);
    CPPUNIT_ASSERT_EQUAL(std::string("callsign"), payload.type);
    CPPUNIT_ASSERT_EQUAL(test_public_key_fingerprint(),
                         payload.reqFingerprint);
    CPPUNIT_ASSERT(payload.reqId.empty());
    CPPUNIT_ASSERT_NO_THROW(
        req.validate_outgoing(self.id(), self.keypair().get(), 3600));

    const std::string again = manager.request_key_via(0, key, direct);
    CPPUNIT_ASSERT_EQUAL(msg_id, again);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sink.sent.size());

    dqvn::KeyRequestRoute bad_dest;
    bad_dest.dest = "N_peer2";
    bad_dest.hops = {"N_peer1", "N_peer3"};
    CPPUNIT_ASSERT(manager.request_key_via(0, key, bad_dest).empty());
    dqvn::KeyRequestRoute local_hop;
    local_hop.dest = "N_peer1";
    local_hop.hops = {self.id(), "N_peer1"};
    CPPUNIT_ASSERT(manager.request_key_via(0, key, local_hop).empty());
    dqvn::KeyRequestRoute empty_hops;
    empty_hops.dest = "N_peer1";
    CPPUNIT_ASSERT(manager.request_key_via(0, key, empty_hops).empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sink.sent.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), manager.outstanding_count());
}

void
KeyQueryManagerSuite::testRequestSendsKeyReqAndCoalesces()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink sink;
    dqvn::KeyQueryManager manager(
        io, self, std::bind(&SendSink::send, &sink, std::placeholders::_1),
        std::chrono::seconds(60));

    const dqvn::Message original =
        make_original("C_origin1", {"C_origin1", "N_hop1"});
    const dqvn::KeyIdentifier key = node_key("N_origin1");
    const std::string msg_id = manager.request_key(1, key, original);
    CPPUNIT_ASSERT(!msg_id.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sink.sent.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), manager.outstanding_count());

    const dqvn::Message& req = sink.sent[0];
    CPPUNIT_ASSERT_EQUAL(std::string("keyReq_v1"), req.header().msgType);
    CPPUNIT_ASSERT_EQUAL(std::string("N_local1"), req.header().src);
    CPPUNIT_ASSERT_EQUAL(std::string("C_origin1"), req.header().dest);
    CPPUNIT_ASSERT(req.header().sourceRoute
                   == (std::vector<std::string>{"N_hop1", "C_origin1"}));
    CPPUNIT_ASSERT(req.header().seenBy
                   == (std::vector<std::string>{"N_local1"}));
    const auto& payload = key_req_payload(req);
    CPPUNIT_ASSERT_EQUAL(std::string("node"), payload.type);
    CPPUNIT_ASSERT_EQUAL(std::string("N_origin1"), payload.reqId);
    CPPUNIT_ASSERT(payload.reqFingerprint.empty());
    CPPUNIT_ASSERT_NO_THROW(
        req.validate_outgoing(self.id(), self.keypair().get(), 3600));

    // Same key and route coalesces and attaches another waiter.
    const std::string again = manager.request_key(2, key, original);
    CPPUNIT_ASSERT_EQUAL(msg_id, again);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sink.sent.size());

    // Same key by a different route is a second outstanding request.
    const dqvn::Message other_path =
        make_original("C_origin1", {"C_origin1", "N_hop2"});
    const std::string other_id = manager.request_key(3, key, other_path);
    CPPUNIT_ASSERT(!other_id.empty());
    CPPUNIT_ASSERT(other_id != msg_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), sink.sent.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), manager.outstanding_count());
}

void
KeyQueryManagerSuite::testCallsignAndFingerprintRequests()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink sink;
    dqvn::KeyQueryManager manager(
        io, self, std::bind(&SendSink::send, &sink, std::placeholders::_1),
        std::chrono::seconds(60));
    const dqvn::Message original =
        make_original("C_origin1", {"C_origin1", "N_hop1"});

    const dqvn::KeyIdentifier callsign = callsign_key();
    CPPUNIT_ASSERT(!manager.request_key(1, callsign, original).empty());
    const auto& callsign_req = key_req_payload(sink.sent[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("callsign"), callsign_req.type);
    CPPUNIT_ASSERT_EQUAL(test_public_key_fingerprint(),
                         callsign_req.reqFingerprint);
    CPPUNIT_ASSERT(callsign_req.reqId.empty());

    dqvn::KeyIdentifier client_fp;
    client_fp.type = dqvn::KeyIdentifier::Type::client;
    client_fp.fingerprint = test_public_key_fingerprint();
    CPPUNIT_ASSERT(!manager.request_key(2, client_fp, original).empty());
    const auto& client_req = key_req_payload(sink.sent[1]);
    CPPUNIT_ASSERT_EQUAL(std::string("client"), client_req.type);
    CPPUNIT_ASSERT_EQUAL(test_public_key_fingerprint(),
                         client_req.reqFingerprint);
    CPPUNIT_ASSERT(client_req.reqId.empty());

    // A node/client key with both identifiers requests by id.
    dqvn::KeyIdentifier client_id = client_key("C_client1");
    client_id.fingerprint = test_public_key_fingerprint();
    CPPUNIT_ASSERT(!manager.request_key(3, client_id, original).empty());
    const auto& id_req = key_req_payload(sink.sent[2]);
    CPPUNIT_ASSERT_EQUAL(std::string("C_client1"), id_req.reqId);
    CPPUNIT_ASSERT(id_req.reqFingerprint.empty());
}

void
KeyQueryManagerSuite::testResponseNotifiesAllWaiters()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink sink;
    ResultSink results;
    dqvn::KeyQueryManager manager(
        io, self, std::bind(&SendSink::send, &sink, std::placeholders::_1),
        std::chrono::seconds(60));
    manager.set_result_callback(
        std::bind(&ResultSink::on_result, &results,
                  std::placeholders::_1, std::placeholders::_2,
                  std::placeholders::_3, std::placeholders::_4));

    const dqvn::Message original =
        make_original("C_origin1", {"C_origin1"});
    const dqvn::KeyIdentifier key = node_key("N_origin1");
    const std::string msg_id = manager.request_key(10, key, original);
    CPPUNIT_ASSERT_EQUAL(msg_id, manager.request_key(11, key, original));
    CPPUNIT_ASSERT(results.events.empty());

    CPPUNIT_ASSERT(manager.on_response(msg_id));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), results.events.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(10), results.events[0].waiter_id);
    CPPUNIT_ASSERT_EQUAL(uint64_t(11), results.events[1].waiter_id);
    CPPUNIT_ASSERT(results.events[0].success);
    CPPUNIT_ASSERT(results.events[1].success);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), manager.outstanding_count());
    CPPUNIT_ASSERT(!manager.on_response(msg_id));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), results.events.size());
}

void
KeyQueryManagerSuite::testErrorNotifiesWaiters()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink sink;
    ResultSink results;
    dqvn::KeyQueryManager manager(
        io, self, std::bind(&SendSink::send, &sink, std::placeholders::_1),
        std::chrono::seconds(60));
    manager.set_result_callback(
        std::bind(&ResultSink::on_result, &results,
                  std::placeholders::_1, std::placeholders::_2,
                  std::placeholders::_3, std::placeholders::_4));

    const dqvn::Message original =
        make_original("C_origin1", {"C_origin1"});
    const std::string msg_id = manager.request_key(
        5, callsign_key(), original);
    CPPUNIT_ASSERT(manager.on_error(msg_id, dqvn::ERR_KEY_UNAVAILABLE, "no key"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), results.events.size());
    CPPUNIT_ASSERT(!results.events[0].success);
    CPPUNIT_ASSERT(results.events[0].detail.find("211") != std::string::npos);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), manager.outstanding_count());
    CPPUNIT_ASSERT(!manager.on_error(msg_id, dqvn::ERR_KEY_UNAVAILABLE, "no key"));
}

void
KeyQueryManagerSuite::testRequestInfoAndUnassociatedRequest()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink sink;
    dqvn::KeyQueryManager manager(
        io, self, std::bind(&SendSink::send, &sink, std::placeholders::_1),
        std::chrono::seconds(60));
    const dqvn::Message original =
        make_original("C_origin1", {"C_origin1", "N_hop1"});
    const dqvn::KeyIdentifier key = node_key("N_owner1");
    const std::string msg_id = manager.request_key(0, key, original);
    CPPUNIT_ASSERT(!msg_id.empty());
    const std::optional<dqvn::KeyQueryManager::RequestInfo> info =
        manager.request_info(msg_id);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(msg_id, info->msg_id);
    CPPUNIT_ASSERT(info->key == key);
    CPPUNIT_ASSERT_EQUAL(std::string("C_origin1"), info->dest);
    CPPUNIT_ASSERT(!manager.request_info("no-such-id").has_value());

    ResultSink results;
    manager.set_result_callback(
        std::bind(&ResultSink::on_result, &results,
                  std::placeholders::_1, std::placeholders::_2,
                  std::placeholders::_3, std::placeholders::_4));
    CPPUNIT_ASSERT(manager.on_response(msg_id));
    CPPUNIT_ASSERT(results.events.empty());
}

void
KeyQueryManagerSuite::testUnsolicitedResponseAndError()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink sink;
    ResultSink results;
    dqvn::KeyQueryManager manager(
        io, self, std::bind(&SendSink::send, &sink, std::placeholders::_1),
        std::chrono::seconds(60));
    manager.set_result_callback(
        std::bind(&ResultSink::on_result, &results,
                  std::placeholders::_1, std::placeholders::_2,
                  std::placeholders::_3, std::placeholders::_4));

    CPPUNIT_ASSERT(!manager.on_response("never-sent"));
    CPPUNIT_ASSERT(!manager.on_error("never-sent", 211, "no key"));
    CPPUNIT_ASSERT(results.events.empty());
    CPPUNIT_ASSERT(sink.sent.empty());
}

void
KeyQueryManagerSuite::testNotifyKeyAvailableByEitherIdentifier()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink sink;
    ResultSink results;
    dqvn::KeyQueryManager manager(
        io, self, std::bind(&SendSink::send, &sink, std::placeholders::_1),
        std::chrono::seconds(60));
    manager.set_result_callback(
        std::bind(&ResultSink::on_result, &results,
                  std::placeholders::_1, std::placeholders::_2,
                  std::placeholders::_3, std::placeholders::_4));

    const dqvn::Message original =
        make_original("C_origin1", {"C_origin1"});
    dqvn::KeyIdentifier key = node_key("N_owner1");
    key.fingerprint = test_public_key_fingerprint();
    CPPUNIT_ASSERT(!manager.request_key(4, key, original).empty());

    dqvn::KeyIdentifier available;
    available.type = dqvn::KeyIdentifier::Type::node;
    available.fingerprint = test_public_key_fingerprint();
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), manager.notify_key_available(available));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), results.events.size());
    CPPUNIT_ASSERT(results.events[0].success);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), manager.outstanding_count());
    CPPUNIT_ASSERT_EQUAL(
        std::size_t(0), manager.notify_key_available(available));
}

void
KeyQueryManagerSuite::testRequestExpires()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink sink;
    ResultSink results;
    dqvn::KeyQueryManager manager(
        io, self, std::bind(&SendSink::send, &sink, std::placeholders::_1),
        std::chrono::seconds(1));
    manager.set_result_callback(
        std::bind(&ResultSink::on_result, &results,
                  std::placeholders::_1, std::placeholders::_2,
                  std::placeholders::_3, std::placeholders::_4));

    const dqvn::Message original =
        make_original("C_origin1", {"C_origin1"});
    const std::string msg_id = manager.request_key(1, node_key("N_origin1"),
                                                   original);
    CPPUNIT_ASSERT(!msg_id.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), manager.outstanding_count());
    io.run_for(std::chrono::seconds(2));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), manager.outstanding_count());
    CPPUNIT_ASSERT(!manager.on_response(msg_id));
    CPPUNIT_ASSERT(results.events.empty());
}
