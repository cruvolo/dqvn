// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Tests for key lookup, response validation, caching, TOFU conflicts and
// eviction (T57a3, gh issue #109), plus the store helpers and key-added
// callbacks it relies on.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <cppunit/extensions/HelperMacros.h>

#include "CallsignKeyStore.h"
#include "CallsignPubKeyStore.h"
#include "ClientCache.h"
#include "ComponentState.h"
#include "KeyCache.h"
#include "KeyQueryHandler.h"
#include "KeyQueryManager.h"
#include "Message.h"
#include "PeerCache.h"
#include "ProtocolErrors.h"
#include "crypto/P384KeyPair.h"
#include "crypto/RsaKeyPair.h"
#include "p384_key_fixtures.h"
#include "test_message_common.h"
#include "test_support.h"

using dqvn_test::make_test_state;
using dqvn_test::test_public_key_fingerprint;
using dqvn_test::test_public_key_pem;

namespace
{

namespace fs = std::filesystem;

struct TestIdentity
{
    std::shared_ptr<dqvn::crypto::P384KeyPair> pair;

    TestIdentity()
        : pair(std::make_shared<dqvn::crypto::P384KeyPair>(
            dqvn::crypto::P384KeyPair::generate()))
    {
    }

    std::string pem() const
    {
        return pair->public_key_pem();
    }

    std::string fingerprint() const
    {
        return pair->fingerprint_wire();
    }
};

dqvn::ComponentState
state_with_key(const std::string& id, const TestIdentity& identity)
{
    dqvn::ComponentState state(id);
    state.set_keypair(identity.pair);
    return state;
}

class KeyCacheGuard
{
public:
    KeyCacheGuard()
        : old_capacity_(dqvn::KeyCache::instance().capacity())
    {
        dqvn::KeyCache::instance().set_capacity(128);
        dqvn::KeyCache::instance().clear();
    }

    ~KeyCacheGuard()
    {
        dqvn::KeyCache::instance().clear();
        dqvn::KeyCache::instance().set_capacity(old_capacity_);
    }

    KeyCacheGuard(const KeyCacheGuard&) = delete;
    KeyCacheGuard& operator=(const KeyCacheGuard&) = delete;

private:
    std::size_t old_capacity_;
};

struct SendSink
{
    std::vector<dqvn::Message> sent;

    bool send(const dqvn::Message& msg)
    {
        sent.push_back(msg);
        return true;
    }
};

struct KeyAddedSink
{
    std::vector<std::pair<std::string, std::string>> events;

    void on_key_added(const std::string& id, const std::string& fingerprint)
    {
        events.emplace_back(id, fingerprint);
    }
};

dqvn::Message
make_original(const std::string& origin_id)
{
    dqvn::ComponentState origin(origin_id);
    origin.set_keypair(std::make_shared<dqvn::crypto::P384KeyPair>(
        dqvn::crypto::P384KeyPair::generate()));
    auto payload = std::make_unique<dqvn::CallsignSigningKeyPayload>();
    payload->publicKey = test_public_key_pem();
    payload->publicKeyFingerprint = test_public_key_fingerprint();
    dqvn::Message msg(std::move(payload), origin);
    msg.header_mutable().seenBy = {origin_id};
    return msg;
}

dqvn::KeyReqPayload
node_req_id(const std::string& id)
{
    dqvn::KeyReqPayload req;
    req.type = "node";
    req.reqId = id;
    return req;
}

dqvn::KeyReqPayload
node_req_fp(const std::string& fp)
{
    dqvn::KeyReqPayload req;
    req.type = "node";
    req.reqFingerprint = fp;
    return req;
}

dqvn::KeyReqPayload
client_req_id(const std::string& id)
{
    dqvn::KeyReqPayload req;
    req.type = "client";
    req.reqId = id;
    return req;
}

dqvn::KeyReqPayload
client_req_fp(const std::string& fp)
{
    dqvn::KeyReqPayload req;
    req.type = "client";
    req.reqFingerprint = fp;
    return req;
}

dqvn::KeyReqPayload
callsign_req_fp(const std::string& fp)
{
    dqvn::KeyReqPayload req;
    req.type = "callsign";
    req.reqFingerprint = fp;
    return req;
}

dqvn::Message
make_key_resp_message(const dqvn::ComponentState& signer,
                      const std::string& dest,
                      const std::string& in_response_to,
                      const std::string& type,
                      const std::string& id,
                      const std::string& fingerprint,
                      const std::string& pem)
{
    auto payload = std::make_unique<dqvn::KeyRespPayload>();
    payload->inResponseTo = in_response_to;
    payload->type = type;
    payload->id = id;
    payload->fingerprint = fingerprint;
    payload->publicKey = pem;
    return dqvn::Message(std::move(payload), signer, dest, 0, {dest});
}

dqvn::KeyIdentifier
make_key(const dqvn::KeyIdentifier::Type type,
         const std::string& id,
         const std::string& fingerprint)
{
    dqvn::KeyIdentifier key;
    key.type = type;
    key.id = id;
    key.fingerprint = fingerprint;
    return key;
}

} // namespace

class KeyQueryHandlerSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(KeyQueryHandlerSuite);
    CPPUNIT_TEST(testNodeResponderLookupMatrix);
    CPPUNIT_TEST(testClientResponderLookupMatrix);
    CPPUNIT_TEST(testNodeKeyResponseCachingAndSelfValidation);
    CPPUNIT_TEST(testClientKeyResponseCaching);
    CPPUNIT_TEST(testCallsignKeyResponseAndClientRejection);
    CPPUNIT_TEST(testResponseRejections);
    CPPUNIT_TEST(testTofuConflicts);
    CPPUNIT_TEST(testEvictionRemovesOnlyNewCacheState);
    CPPUNIT_TEST(testStoreHelpersAndCallbacks);
    CPPUNIT_TEST(testCompressedPemLookupAndLegacyRefusal);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeResponderLookupMatrix();
    void testClientResponderLookupMatrix();
    void testNodeKeyResponseCachingAndSelfValidation();
    void testClientKeyResponseCaching();
    void testCallsignKeyResponseAndClientRejection();
    void testResponseRejections();
    void testTofuConflicts();
    void testEvictionRemovesOnlyNewCacheState();
    void testStoreHelpersAndCallbacks();
    void testCompressedPemLookupAndLegacyRefusal();
};

CPPUNIT_TEST_SUITE_REGISTRATION(KeyQueryHandlerSuite);

void
KeyQueryHandlerSuite::testNodeResponderLookupMatrix()
{
    KeyCacheGuard guard;
    dqvn_test::TempDir scratch("dqvn-keyquery-node-");
    dqvn::PeerCache peer_cache((scratch.path() / "peer-cache.json").string());
    dqvn::ClientCache client_cache((scratch.path() / "client-info.json").string());
    dqvn::CallsignPubKeyStore callsign_store(
        (scratch.path() / "callsign-pub").string());

    const TestIdentity self_identity;
    const dqvn::ComponentState self = state_with_key("N_self1", self_identity);
    const TestIdentity peer_identity;
    const TestIdentity client_identity;
    const TestIdentity callsign_identity;

    CPPUNIT_ASSERT(peer_cache.add_identity(
        "test", "N_peer1", peer_identity.pem()));
    dqvn::ClientInfo client;
    client.id = "C_client1";
    client.pubkey = client_identity.pem();
    CPPUNIT_ASSERT(client_cache.add("test", client));
    CPPUNIT_ASSERT(callsign_store.add(callsign_identity.fingerprint(),
                                      callsign_identity.pem()));

    dqvn::KeyQueryHandler handler(dqvn::KeyQueryHandler::Role::node,
                                  self,
                                  "test",
                                  peer_cache,
                                  client_cache,
                                  &callsign_store,
                                  nullptr);

    const dqvn::KeyQueryHandler::LookupResult own =
        handler.build_key_response("req-self", node_req_id("N_self1"));
    CPPUNIT_ASSERT(own.found);
    CPPUNIT_ASSERT_EQUAL(std::string("N_self1"), own.payload.id);
    CPPUNIT_ASSERT_EQUAL(self_identity.fingerprint(), own.payload.fingerprint);
    CPPUNIT_ASSERT_EQUAL(self_identity.pem(), own.payload.publicKey);
    CPPUNIT_ASSERT_EQUAL(std::string("req-self"), own.payload.inResponseTo);
    CPPUNIT_ASSERT_EQUAL(std::string(), own.payload.validate());

    const dqvn::KeyQueryHandler::LookupResult own_fp =
        handler.build_key_response("req-selffp",
                                   node_req_fp(self_identity.fingerprint()));
    CPPUNIT_ASSERT(own_fp.found);
    CPPUNIT_ASSERT_EQUAL(std::string("N_self1"), own_fp.payload.id);

    const dqvn::KeyQueryHandler::LookupResult peer =
        handler.build_key_response("req-peer", node_req_id("N_peer1"));
    CPPUNIT_ASSERT(peer.found);
    CPPUNIT_ASSERT_EQUAL(std::string("N_peer1"), peer.payload.id);
    CPPUNIT_ASSERT_EQUAL(peer_identity.fingerprint(), peer.payload.fingerprint);
    CPPUNIT_ASSERT_EQUAL(peer_identity.pem(), peer.payload.publicKey);
    CPPUNIT_ASSERT_EQUAL(std::string(), peer.payload.validate());

    const dqvn::KeyQueryHandler::LookupResult peer_fp =
        handler.build_key_response("req-peerfp",
                                   node_req_fp(peer_identity.fingerprint()));
    CPPUNIT_ASSERT(peer_fp.found);
    CPPUNIT_ASSERT_EQUAL(std::string("N_peer1"), peer_fp.payload.id);
    CPPUNIT_ASSERT_EQUAL(peer_identity.fingerprint(), peer_fp.payload.fingerprint);

    const dqvn::KeyQueryHandler::LookupResult client_by_id =
        handler.build_key_response("req-client", client_req_id("C_client1"));
    CPPUNIT_ASSERT(client_by_id.found);
    CPPUNIT_ASSERT_EQUAL(std::string("C_client1"), client_by_id.payload.id);
    CPPUNIT_ASSERT_EQUAL(client_identity.fingerprint(),
                         client_by_id.payload.fingerprint);

    const dqvn::KeyQueryHandler::LookupResult client_by_fp =
        handler.build_key_response("req-clientfp",
                                   client_req_fp(client_identity.fingerprint()));
    CPPUNIT_ASSERT(client_by_fp.found);
    CPPUNIT_ASSERT_EQUAL(std::string("C_client1"), client_by_fp.payload.id);

    const dqvn::KeyQueryHandler::LookupResult callsign =
        handler.build_key_response(
            "req-callsign",
            callsign_req_fp(callsign_identity.fingerprint()));
    CPPUNIT_ASSERT(callsign.found);
    CPPUNIT_ASSERT(callsign.payload.id.empty());
    CPPUNIT_ASSERT_EQUAL(callsign_identity.fingerprint(),
                         callsign.payload.fingerprint);
    CPPUNIT_ASSERT_EQUAL(callsign_identity.pem(), callsign.payload.publicKey);
    CPPUNIT_ASSERT_EQUAL(std::string(), callsign.payload.validate());

    const dqvn::KeyQueryHandler::LookupResult unknown =
        handler.build_key_response("req-unknown", node_req_id("N_missing1"));
    CPPUNIT_ASSERT(!unknown.found);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_KEY_UNAVAILABLE),
                         unknown.error_num);
    CPPUNIT_ASSERT(!unknown.reason.empty());

    CPPUNIT_ASSERT(!handler.build_key_response(
                        "req-wrongtype",
                        node_req_fp(client_identity.fingerprint()))
                        .found);
    CPPUNIT_ASSERT(!handler.build_key_response(
                        "req-wrongtype2",
                        client_req_fp(peer_identity.fingerprint()))
                        .found);
    CPPUNIT_ASSERT(!handler.build_key_response(
                        "req-badcallsign",
                        callsign_req_fp(peer_identity.fingerprint()))
                        .found);
}

void
KeyQueryHandlerSuite::testClientResponderLookupMatrix()
{
    KeyCacheGuard guard;
    dqvn_test::TempDir scratch("dqvn-keyquery-client-");
    dqvn::PeerCache peer_cache((scratch.path() / "peer-cache.json").string());
    dqvn::ClientCache client_cache((scratch.path() / "client-info.json").string());
    dqvn::CallsignKeyStore callsign_keys((scratch.path() / "callsign-keys").string());
    dqvn::CallsignPubKeyStore callsign_pub(
        (scratch.path() / "callsign-pub").string());

    const TestIdentity self_identity;
    const dqvn::ComponentState self = state_with_key("C_self1", self_identity);
    const TestIdentity peer_identity;
    const TestIdentity other_client_identity;
    CPPUNIT_ASSERT(peer_cache.add_identity(
        "test", "N_peer2", peer_identity.pem()));
    dqvn::ClientInfo other;
    other.id = "C_other2";
    other.pubkey = other_client_identity.pem();
    CPPUNIT_ASSERT(client_cache.add("test", other));

    const std::shared_ptr<const dqvn::crypto::KeyPair> private_key =
        callsign_keys.key_for_callsign("K1ABC");
    const std::string callsign_fp = private_key->fingerprint_wire();
    const std::string callsign_pem = private_key->public_key_pem();

    // A key in the node-side CallsignPubKeyStore must not be visible to a
    // client responder that does not hold its private key.
    const TestIdentity pub_only_identity;
    CPPUNIT_ASSERT(callsign_pub.add(pub_only_identity.fingerprint(),
                                    pub_only_identity.pem()));

    dqvn::KeyQueryHandler handler(dqvn::KeyQueryHandler::Role::client,
                                  self,
                                  "test",
                                  peer_cache,
                                  client_cache,
                                  &callsign_pub,
                                  &callsign_keys);

    const dqvn::KeyQueryHandler::LookupResult own =
        handler.build_key_response("req-own", client_req_id("C_self1"));
    CPPUNIT_ASSERT(own.found);
    CPPUNIT_ASSERT_EQUAL(std::string("C_self1"), own.payload.id);
    CPPUNIT_ASSERT_EQUAL(self_identity.fingerprint(), own.payload.fingerprint);

    const dqvn::KeyQueryHandler::LookupResult own_fp =
        handler.build_key_response(
            "req-ownfp", client_req_fp(self_identity.fingerprint()));
    CPPUNIT_ASSERT(own_fp.found);
    CPPUNIT_ASSERT_EQUAL(std::string("C_self1"), own_fp.payload.id);

    const dqvn::KeyQueryHandler::LookupResult peer =
        handler.build_key_response("req-peer", node_req_id("N_peer2"));
    CPPUNIT_ASSERT(peer.found);
    CPPUNIT_ASSERT_EQUAL(std::string("N_peer2"), peer.payload.id);

    const dqvn::KeyQueryHandler::LookupResult peer_fp =
        handler.build_key_response(
            "req-peerfp", node_req_fp(peer_identity.fingerprint()));
    CPPUNIT_ASSERT(peer_fp.found);
    CPPUNIT_ASSERT_EQUAL(std::string("N_peer2"), peer_fp.payload.id);

    const dqvn::KeyQueryHandler::LookupResult other_by_id =
        handler.build_key_response("req-other", client_req_id("C_other2"));
    CPPUNIT_ASSERT(other_by_id.found);
    CPPUNIT_ASSERT_EQUAL(other_client_identity.fingerprint(),
                         other_by_id.payload.fingerprint);

    const dqvn::KeyQueryHandler::LookupResult own_callsign =
        handler.build_key_response("req-callsign",
                                   callsign_req_fp(callsign_fp));
    CPPUNIT_ASSERT(own_callsign.found);
    CPPUNIT_ASSERT(own_callsign.payload.id.empty());
    CPPUNIT_ASSERT_EQUAL(callsign_fp, own_callsign.payload.fingerprint);
    CPPUNIT_ASSERT_EQUAL(callsign_pem, own_callsign.payload.publicKey);

    CPPUNIT_ASSERT(!handler.build_key_response(
                        "req-pubonly",
                        callsign_req_fp(pub_only_identity.fingerprint()))
                        .found);
}

void
KeyQueryHandlerSuite::testNodeKeyResponseCachingAndSelfValidation()
{
    KeyCacheGuard guard;
    dqvn_test::TempDir scratch("dqvn-keyquery-cache-");
    dqvn::PeerCache peer_cache((scratch.path() / "peer-cache.json").string());
    dqvn::ClientCache client_cache((scratch.path() / "client-info.json").string());

    const TestIdentity local_identity;
    const dqvn::ComponentState local = state_with_key("N_local1", local_identity);
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    SendSink send;
    dqvn::KeyQueryManager manager(
        io,
        local,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        std::chrono::seconds(60));
    dqvn::KeyQueryHandler handler(dqvn::KeyQueryHandler::Role::node,
                                  local,
                                  "test",
                                  peer_cache,
                                  client_cache,
                                  nullptr,
                                  nullptr);

    const dqvn::Message original = make_original("C_origin1");
    const TestIdentity origin_identity;
    const dqvn::ComponentState origin = state_with_key("N_origin1", origin_identity);

    // Originator's own key: self-validates with the returned key, then adds an
    // identity-only PeerCache record and the parsed KeyCache entry.
    const dqvn::KeyIdentifier origin_key = make_key(
        dqvn::KeyIdentifier::Type::node, "N_origin1", std::string());
    const std::string req1 = manager.request_key(1, origin_key, original);
    CPPUNIT_ASSERT(!req1.empty());
    const dqvn::Message resp1 = make_key_resp_message(
        origin, "N_local1", req1, "node", "N_origin1",
        origin_identity.fingerprint(), origin_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult result1 =
        handler.handle_key_response(resp1, manager);
    CPPUNIT_ASSERT(result1.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kAccepted);
    CPPUNIT_ASSERT(result1.receipt.node_identity_added);
    CPPUNIT_ASSERT(!result1.receipt.node_pubkey_pinned);
    CPPUNIT_ASSERT_EQUAL(std::string("N_origin1"), result1.key.id);
    CPPUNIT_ASSERT_EQUAL(origin_identity.fingerprint(), result1.key.fingerprint);
    const std::optional<dqvn::PeerInfo> cached_origin =
        peer_cache.identity_info("test", "N_origin1");
    CPPUNIT_ASSERT(cached_origin.has_value());
    CPPUNIT_ASSERT_EQUAL(origin_identity.pem(), cached_origin->pubkey);
    const std::shared_ptr<const dqvn::crypto::KeyPair> cached_pair =
        dqvn::KeyCache::instance().peek("N_origin1");
    CPPUNIT_ASSERT(cached_pair);
    CPPUNIT_ASSERT_EQUAL(origin_identity.fingerprint(),
                         cached_pair->fingerprint_wire());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), manager.outstanding_count());

    // A known keyless identity has the key pinned instead of a second record.
    const TestIdentity peer_identity;
    CPPUNIT_ASSERT(peer_cache.add_identity("test", "N_peer1"));
    const TestIdentity third_party_identity;
    const dqvn::ComponentState third_party =
        state_with_key("N_third1", third_party_identity);
    const std::string req2 = manager.request_key(
        2,
        make_key(dqvn::KeyIdentifier::Type::node, "N_peer1", std::string()),
        original);
    const dqvn::Message resp2 = make_key_resp_message(
        third_party, "N_local1", req2, "node", "N_peer1",
        peer_identity.fingerprint(), peer_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult result2 =
        handler.handle_key_response(resp2, manager);
    CPPUNIT_ASSERT(result2.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kAccepted);
    CPPUNIT_ASSERT(!result2.receipt.node_identity_added);
    CPPUNIT_ASSERT(result2.receipt.node_pubkey_pinned);
    CPPUNIT_ASSERT_EQUAL(peer_identity.pem(),
                         peer_cache.identity_info("test", "N_peer1")->pubkey);

    // A response with the same already-known key changes nothing.
    const std::string req3 = manager.request_key(
        3,
        make_key(dqvn::KeyIdentifier::Type::node, "N_peer1", std::string()),
        original);
    const dqvn::Message resp3 = make_key_resp_message(
        third_party, "N_local1", req3, "node", "N_peer1",
        peer_identity.fingerprint(), peer_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult result3 =
        handler.handle_key_response(resp3, manager);
    CPPUNIT_ASSERT(result3.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kAccepted);
    CPPUNIT_ASSERT(!result3.receipt.changed());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), manager.outstanding_count());

    // A response claiming the originator's id and key must authenticate the
    // frame with that key; a mismatched signer is dropped before caching.
    const TestIdentity evil_claimed;
    const TestIdentity evil_signer;
    const dqvn::ComponentState wrong_signer =
        state_with_key("N_evil1", evil_signer);
    const std::string req4 = manager.request_key(
        4,
        make_key(dqvn::KeyIdentifier::Type::node, "N_evil1", std::string()),
        original);
    const dqvn::Message bad_resp = make_key_resp_message(
        wrong_signer, "N_local1", req4, "node", "N_evil1",
        evil_claimed.fingerprint(), evil_claimed.pem());
    const dqvn::KeyQueryHandler::ResponseResult result4 =
        handler.handle_key_response(bad_resp, manager);
    CPPUNIT_ASSERT(result4.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kDropped);
    CPPUNIT_ASSERT(result4.detail.find("does not verify") != std::string::npos);
    CPPUNIT_ASSERT(!peer_cache.identity_info("test", "N_evil1").has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), manager.outstanding_count());
}

void
KeyQueryHandlerSuite::testClientKeyResponseCaching()
{
    KeyCacheGuard guard;
    dqvn_test::TempDir scratch("dqvn-keyquery-clientcache-");
    dqvn::PeerCache peer_cache((scratch.path() / "peer-cache.json").string());
    dqvn::ClientCache client_cache((scratch.path() / "client-info.json").string());

    const TestIdentity local_identity;
    const dqvn::ComponentState local = state_with_key("N_local1", local_identity);
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    SendSink send;
    dqvn::KeyQueryManager manager(
        io,
        local,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        std::chrono::seconds(60));
    dqvn::KeyQueryHandler handler(dqvn::KeyQueryHandler::Role::node,
                                  local,
                                  "test",
                                  peer_cache,
                                  client_cache,
                                  nullptr,
                                  nullptr);
    const dqvn::Message original = make_original("C_origin1");
    const TestIdentity origin_identity;
    const dqvn::ComponentState origin = state_with_key("N_origin1", origin_identity);
    const TestIdentity client_identity;

    const std::string req1 = manager.request_key(
        1,
        make_key(dqvn::KeyIdentifier::Type::client, "C_client1", std::string()),
        original);
    const dqvn::Message resp1 = make_key_resp_message(
        origin, "N_local1", req1, "client", "C_client1",
        client_identity.fingerprint(), client_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult result1 =
        handler.handle_key_response(resp1, manager);
    CPPUNIT_ASSERT(result1.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kAccepted);
    CPPUNIT_ASSERT(result1.receipt.client_entry_added);
    const std::optional<dqvn::ClientInfo> info =
        client_cache.client_info("test", "C_client1");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(client_identity.pem(), info->pubkey);
    CPPUNIT_ASSERT(info->lastAddress.empty());
    CPPUNIT_ASSERT_EQUAL(int64_t(0), info->lastMessage);
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().peek("C_client1"));

    // Pin a keyless existing client entry instead of adding another.
    dqvn::ClientInfo keyless;
    keyless.id = "C_client2";
    CPPUNIT_ASSERT(client_cache.add("test", keyless));
    const TestIdentity client2_identity;
    const std::string req2 = manager.request_key(
        2,
        make_key(dqvn::KeyIdentifier::Type::client, "C_client2", std::string()),
        original);
    const dqvn::Message resp2 = make_key_resp_message(
        origin, "N_local1", req2, "client", "C_client2",
        client2_identity.fingerprint(), client2_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult result2 =
        handler.handle_key_response(resp2, manager);
    CPPUNIT_ASSERT(result2.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kAccepted);
    CPPUNIT_ASSERT(!result2.receipt.client_entry_added);
    CPPUNIT_ASSERT(result2.receipt.client_pubkey_pinned);
    CPPUNIT_ASSERT_EQUAL(client2_identity.pem(),
                         client_cache.client_info("test", "C_client2")->pubkey);
}

void
KeyQueryHandlerSuite::testCallsignKeyResponseAndClientRejection()
{
    KeyCacheGuard guard;
    dqvn_test::TempDir scratch("dqvn-keyquery-callsign-");
    dqvn::PeerCache peer_cache((scratch.path() / "peer-cache.json").string());
    dqvn::ClientCache client_cache((scratch.path() / "client-info.json").string());
    dqvn::CallsignPubKeyStore callsign_store(
        (scratch.path() / "callsign-pub").string());

    const TestIdentity local_identity;
    const dqvn::ComponentState local = state_with_key("N_local1", local_identity);
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    SendSink send;
    dqvn::KeyQueryManager manager(
        io,
        local,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        std::chrono::seconds(60));
    dqvn::KeyQueryHandler node_handler(dqvn::KeyQueryHandler::Role::node,
                                       local,
                                       "test",
                                       peer_cache,
                                       client_cache,
                                       &callsign_store,
                                       nullptr);
    const dqvn::Message original = make_original("C_origin1");
    const TestIdentity origin_identity;
    const dqvn::ComponentState origin = state_with_key("N_origin1", origin_identity);
    const TestIdentity callsign_identity;

    const std::string req1 = manager.request_key(
        1,
        make_key(dqvn::KeyIdentifier::Type::callsign, std::string(),
                 callsign_identity.fingerprint()),
        original);
    const dqvn::Message resp1 = make_key_resp_message(
        origin, "N_local1", req1, "callsign", std::string(),
        callsign_identity.fingerprint(), callsign_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult result1 =
        node_handler.handle_key_response(resp1, manager);
    CPPUNIT_ASSERT(result1.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kAccepted);
    CPPUNIT_ASSERT(result1.receipt.callsign_added);
    const std::optional<std::string> stored =
        callsign_store.find(callsign_identity.fingerprint());
    CPPUNIT_ASSERT(stored.has_value());
    CPPUNIT_ASSERT_EQUAL(callsign_identity.pem(), *stored);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), manager.outstanding_count());

    const std::string req2 = manager.request_key(
        2,
        make_key(dqvn::KeyIdentifier::Type::callsign, std::string(),
                 callsign_identity.fingerprint()),
        original);
    const dqvn::Message resp2 = make_key_resp_message(
        origin, "N_local1", req2, "callsign", std::string(),
        callsign_identity.fingerprint(), callsign_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult result2 =
        node_handler.handle_key_response(resp2, manager);
    CPPUNIT_ASSERT(result2.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kAccepted);
    CPPUNIT_ASSERT(!result2.receipt.changed());

    // A client drops a callsign key response even when a request exists.
    const TestIdentity client_local_identity;
    const dqvn::ComponentState client_local =
        state_with_key("C_local1", client_local_identity);
    dqvn::KeyQueryManager client_manager(
        io,
        client_local,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        std::chrono::seconds(60));
    dqvn::CallsignKeyStore callsign_keys(
        (scratch.path() / "callsign-keys").string());
    dqvn::KeyQueryHandler client_handler(dqvn::KeyQueryHandler::Role::client,
                                         client_local,
                                         "test",
                                         peer_cache,
                                         client_cache,
                                         nullptr,
                                         &callsign_keys);
    const std::string req3 = client_manager.request_key(
        3,
        make_key(dqvn::KeyIdentifier::Type::callsign, std::string(),
                 callsign_identity.fingerprint()),
        original);
    const dqvn::Message resp3 = make_key_resp_message(
        origin, "C_local1", req3, "callsign", std::string(),
        callsign_identity.fingerprint(), callsign_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult result3 =
        client_handler.handle_key_response(resp3, client_manager);
    CPPUNIT_ASSERT(result3.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kDropped);
    CPPUNIT_ASSERT(result3.detail.find("callsign") != std::string::npos);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         client_manager.outstanding_count());
}

void
KeyQueryHandlerSuite::testResponseRejections()
{
    KeyCacheGuard guard;
    dqvn_test::TempDir scratch("dqvn-keyquery-reject-");
    dqvn::PeerCache peer_cache((scratch.path() / "peer-cache.json").string());
    dqvn::ClientCache client_cache((scratch.path() / "client-info.json").string());

    const TestIdentity local_identity;
    const dqvn::ComponentState local = state_with_key("N_local1", local_identity);
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    SendSink send;
    dqvn::KeyQueryManager manager(
        io,
        local,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        std::chrono::seconds(60));
    dqvn::KeyQueryHandler handler(dqvn::KeyQueryHandler::Role::node,
                                  local,
                                  "test",
                                  peer_cache,
                                  client_cache,
                                  nullptr,
                                  nullptr);
    const dqvn::Message original = make_original("C_origin1");
    const TestIdentity origin_identity;
    const dqvn::ComponentState origin = state_with_key("N_origin1", origin_identity);
    const TestIdentity key_identity;

    // Unsolicited response.
    const dqvn::Message unsolicited = make_key_resp_message(
        origin, "N_local1", "no-such-request", "node", "N_peer1",
        key_identity.fingerprint(), key_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult r_unsolicited =
        handler.handle_key_response(unsolicited, manager);
    CPPUNIT_ASSERT(r_unsolicited.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kDropped);
    CPPUNIT_ASSERT(r_unsolicited.detail.find("unsolicited") != std::string::npos);
    CPPUNIT_ASSERT(!peer_cache.identity_info("test", "N_peer1").has_value());

    // Wrong type for the outstanding request.
    const std::string req1 = manager.request_key(
        1,
        make_key(dqvn::KeyIdentifier::Type::node, "N_peer1", std::string()),
        original);
    const dqvn::Message wrong_type = make_key_resp_message(
        origin, "N_local1", req1, "client", "C_client1",
        key_identity.fingerprint(), key_identity.pem());
    CPPUNIT_ASSERT(handler.handle_key_response(wrong_type, manager).status
                   == dqvn::KeyQueryHandler::ResponseStatus::kDropped);
    CPPUNIT_ASSERT(!client_cache.client_info("test", "C_client1").has_value());
    CPPUNIT_ASSERT(!peer_cache.identity_info("test", "N_peer1").has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), manager.outstanding_count());

    // Mismatched id.
    const dqvn::Message wrong_id = make_key_resp_message(
        origin, "N_local1", req1, "node", "N_other1",
        key_identity.fingerprint(), key_identity.pem());
    CPPUNIT_ASSERT(handler.handle_key_response(wrong_id, manager).status
                   == dqvn::KeyQueryHandler::ResponseStatus::kDropped);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), manager.outstanding_count());

    // Request carried both id and expected fingerprint; the response key does
    // not match the expected fingerprint.
    manager.remove_waiter(1);
    const TestIdentity other_identity;
    const std::string req2 = manager.request_key(
        2,
        make_key(dqvn::KeyIdentifier::Type::node, "N_peer2",
                 key_identity.fingerprint()),
        original);
    const dqvn::Message wrong_fp = make_key_resp_message(
        origin, "N_local1", req2, "node", "N_peer2",
        other_identity.fingerprint(), other_identity.pem());
    CPPUNIT_ASSERT(handler.handle_key_response(wrong_fp, manager).status
                   == dqvn::KeyQueryHandler::ResponseStatus::kDropped);
    CPPUNIT_ASSERT(!peer_cache.identity_info("test", "N_peer2").has_value());

    // Request by fingerprint accepts a response that includes the id.
    const std::string req3 = manager.request_key(
        3,
        make_key(dqvn::KeyIdentifier::Type::node, std::string(),
                 key_identity.fingerprint()),
        original);
    const dqvn::Message ok_fp = make_key_resp_message(
        origin, "N_local1", req3, "node", "N_peer3",
        key_identity.fingerprint(), key_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult r_ok =
        handler.handle_key_response(ok_fp, manager);
    CPPUNIT_ASSERT(r_ok.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kAccepted);
    CPPUNIT_ASSERT(peer_cache.identity_info("test", "N_peer3").has_value());

    // A node/client response with no id when the request had none and no
    // existing identity matches the fingerprint is unusable.
    const TestIdentity unattached_identity;
    const std::string req4 = manager.request_key(
        4,
        make_key(dqvn::KeyIdentifier::Type::node, std::string(),
                 unattached_identity.fingerprint()),
        original);
    const dqvn::Message no_id = make_key_resp_message(
        origin, "N_local1", req4, "node", std::string(),
        unattached_identity.fingerprint(), unattached_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult r_no_id =
        handler.handle_key_response(no_id, manager);
    CPPUNIT_ASSERT(r_no_id.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kDropped);
    CPPUNIT_ASSERT(r_no_id.detail.find("no id") != std::string::npos);
}

void
KeyQueryHandlerSuite::testTofuConflicts()
{
    KeyCacheGuard guard;
    dqvn_test::TempDir scratch("dqvn-keyquery-conflict-");
    dqvn::PeerCache peer_cache((scratch.path() / "peer-cache.json").string());
    dqvn::ClientCache client_cache((scratch.path() / "client-info.json").string());

    const TestIdentity local_identity;
    const dqvn::ComponentState local = state_with_key("N_local1", local_identity);
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    SendSink send;
    dqvn::KeyQueryManager manager(
        io,
        local,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        std::chrono::seconds(60));
    dqvn::KeyQueryHandler handler(dqvn::KeyQueryHandler::Role::node,
                                  local,
                                  "test",
                                  peer_cache,
                                  client_cache,
                                  nullptr,
                                  nullptr);
    const dqvn::Message original = make_original("C_origin1");
    const TestIdentity origin_identity;
    const dqvn::ComponentState origin = state_with_key("N_origin1", origin_identity);
    const TestIdentity old_key;
    const TestIdentity new_key;

    // Existing node key cannot be changed.
    CPPUNIT_ASSERT(peer_cache.add_identity("test", "N_peer1", old_key.pem()));
    const std::string req1 = manager.request_key(
        1,
        make_key(dqvn::KeyIdentifier::Type::node, "N_peer1", std::string()),
        original);
    const dqvn::Message conflict_node = make_key_resp_message(
        origin, "N_local1", req1, "node", "N_peer1",
        new_key.fingerprint(), new_key.pem());
    const dqvn::KeyQueryHandler::ResponseResult r1 =
        handler.handle_key_response(conflict_node, manager);
    CPPUNIT_ASSERT(r1.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kDropped);
    CPPUNIT_ASSERT(r1.detail.find("change") != std::string::npos);
    CPPUNIT_ASSERT_EQUAL(old_key.pem(),
                         peer_cache.identity_info("test", "N_peer1")->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), manager.outstanding_count());

    // Existing client key cannot be changed.
    dqvn::ClientInfo client;
    client.id = "C_client1";
    client.pubkey = old_key.pem();
    CPPUNIT_ASSERT(client_cache.add("test", client));
    const std::string req2 = manager.request_key(
        2,
        make_key(dqvn::KeyIdentifier::Type::client, "C_client1", std::string()),
        original);
    const dqvn::Message conflict_client = make_key_resp_message(
        origin, "N_local1", req2, "client", "C_client1",
        new_key.fingerprint(), new_key.pem());
    CPPUNIT_ASSERT(handler.handle_key_response(conflict_client, manager).status
                   == dqvn::KeyQueryHandler::ResponseStatus::kDropped);
    CPPUNIT_ASSERT_EQUAL(old_key.pem(),
                         client_cache.client_info("test", "C_client1")->pubkey);

    // An existing parsed KeyCache entry for an id also blocks a different key.
    dqvn::KeyCache::instance().put("N_cache1", old_key.pem(), old_key.pair);
    const std::string req3 = manager.request_key(
        3,
        make_key(dqvn::KeyIdentifier::Type::node, "N_cache1", std::string()),
        original);
    const dqvn::Message conflict_cache = make_key_resp_message(
        origin, "N_local1", req3, "node", "N_cache1",
        new_key.fingerprint(), new_key.pem());
    CPPUNIT_ASSERT(handler.handle_key_response(conflict_cache, manager).status
                   == dqvn::KeyQueryHandler::ResponseStatus::kDropped);
    CPPUNIT_ASSERT(!peer_cache.identity_info("test", "N_cache1").has_value());
}

void
KeyQueryHandlerSuite::testEvictionRemovesOnlyNewCacheState()
{
    KeyCacheGuard guard;
    dqvn_test::TempDir scratch("dqvn-keyquery-evict-");
    dqvn::PeerCache peer_cache((scratch.path() / "peer-cache.json").string());
    dqvn::ClientCache client_cache((scratch.path() / "client-info.json").string());
    dqvn::CallsignPubKeyStore callsign_store(
        (scratch.path() / "callsign-pub").string());

    const TestIdentity local_identity;
    const dqvn::ComponentState local = state_with_key("N_local1", local_identity);
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    SendSink send;
    dqvn::KeyQueryManager manager(
        io,
        local,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        std::chrono::seconds(60));
    dqvn::KeyQueryHandler handler(dqvn::KeyQueryHandler::Role::node,
                                  local,
                                  "test",
                                  peer_cache,
                                  client_cache,
                                  &callsign_store,
                                  nullptr);
    const dqvn::Message original = make_original("C_origin1");
    const TestIdentity origin_identity;
    const dqvn::ComponentState origin = state_with_key("N_origin1", origin_identity);
    const TestIdentity key_identity;

    uint64_t waiter = 1;
    // A newly created node identity record is removed.
    const std::string req1 = manager.request_key(
        waiter++,
        make_key(dqvn::KeyIdentifier::Type::node, "N_added1", std::string()),
        original);
    const dqvn::Message resp1 = make_key_resp_message(
        origin, "N_local1", req1, "node", "N_added1",
        key_identity.fingerprint(), key_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult r1 =
        handler.handle_key_response(resp1, manager);
    CPPUNIT_ASSERT(r1.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kAccepted);
    CPPUNIT_ASSERT(handler.evict_key(r1.receipt));
    CPPUNIT_ASSERT(!peer_cache.identity_info("test", "N_added1").has_value());
    CPPUNIT_ASSERT(!dqvn::KeyCache::instance().peek("N_added1"));
    CPPUNIT_ASSERT(!handler.evict_key(r1.receipt));

    // A pin on a pre-existing keyless node identity is cleared but the id
    // stays.
    const TestIdentity pinned_identity;
    CPPUNIT_ASSERT(peer_cache.add_identity("test", "N_pinned1"));
    const std::string req2 = manager.request_key(
        waiter++,
        make_key(dqvn::KeyIdentifier::Type::node, "N_pinned1", std::string()),
        original);
    const dqvn::Message resp2 = make_key_resp_message(
        origin, "N_local1", req2, "node", "N_pinned1",
        pinned_identity.fingerprint(), pinned_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult r2 =
        handler.handle_key_response(resp2, manager);
    CPPUNIT_ASSERT(r2.receipt.node_pubkey_pinned);
    CPPUNIT_ASSERT(handler.evict_key(r2.key));
    const std::optional<dqvn::PeerInfo> pinned_after =
        peer_cache.identity_info("test", "N_pinned1");
    CPPUNIT_ASSERT(pinned_after.has_value());
    CPPUNIT_ASSERT(pinned_after->pubkey.empty());
    CPPUNIT_ASSERT(!dqvn::KeyCache::instance().peek("N_pinned1"));

    // A newly added client entry is removed.
    const TestIdentity client_identity;
    const std::string req3 = manager.request_key(
        waiter++,
        make_key(dqvn::KeyIdentifier::Type::client, "C_added1", std::string()),
        original);
    const dqvn::Message resp3 = make_key_resp_message(
        origin, "N_local1", req3, "client", "C_added1",
        client_identity.fingerprint(), client_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult r3 =
        handler.handle_key_response(resp3, manager);
    CPPUNIT_ASSERT(handler.evict_key(r3.receipt));
    CPPUNIT_ASSERT(!client_cache.has("test", "C_added1"));
    CPPUNIT_ASSERT(!dqvn::KeyCache::instance().peek("C_added1"));

    // A pin on a pre-existing keyless client entry is cleared but the entry
    // stays.
    dqvn::ClientInfo keyless;
    keyless.id = "C_pinned1";
    CPPUNIT_ASSERT(client_cache.add("test", keyless));
    const TestIdentity pinned_client;
    const std::string req4 = manager.request_key(
        waiter++,
        make_key(dqvn::KeyIdentifier::Type::client, "C_pinned1", std::string()),
        original);
    const dqvn::Message resp4 = make_key_resp_message(
        origin, "N_local1", req4, "client", "C_pinned1",
        pinned_client.fingerprint(), pinned_client.pem());
    const dqvn::KeyQueryHandler::ResponseResult r4 =
        handler.handle_key_response(resp4, manager);
    CPPUNIT_ASSERT(handler.evict_key(r4.receipt));
    CPPUNIT_ASSERT(client_cache.has("test", "C_pinned1"));
    CPPUNIT_ASSERT(client_cache.client_info("test", "C_pinned1")->pubkey.empty());

    // A newly added callsign key file is removed.
    const TestIdentity callsign_identity;
    const std::string req5 = manager.request_key(
        waiter++,
        make_key(dqvn::KeyIdentifier::Type::callsign, std::string(),
                 callsign_identity.fingerprint()),
        original);
    const dqvn::Message resp5 = make_key_resp_message(
        origin, "N_local1", req5, "callsign", std::string(),
        callsign_identity.fingerprint(), callsign_identity.pem());
    const dqvn::KeyQueryHandler::ResponseResult r5 =
        handler.handle_key_response(resp5, manager);
    CPPUNIT_ASSERT(r5.receipt.callsign_added);
    CPPUNIT_ASSERT(handler.evict_key(r5.receipt));
    CPPUNIT_ASSERT(!callsign_store.find(callsign_identity.fingerprint()).has_value());
    CPPUNIT_ASSERT(!fs::exists(
        callsign_store.key_path(callsign_identity.fingerprint())));
}

void
KeyQueryHandlerSuite::testStoreHelpersAndCallbacks()
{
    KeyCacheGuard guard;
    dqvn_test::TempDir scratch("dqvn-keyquery-stores-");
    dqvn::PeerCache peer_cache((scratch.path() / "peer-cache.json").string());
    dqvn::ClientCache client_cache((scratch.path() / "client-info.json").string());
    dqvn::CallsignPubKeyStore callsign_store(
        (scratch.path() / "callsign-pub").string());
    dqvn::CallsignKeyStore callsign_keys(
        (scratch.path() / "callsign-keys").string());

    const TestIdentity peer_identity;
    const TestIdentity client_identity;
    KeyAddedSink peer_added;
    KeyAddedSink client_added;
    peer_cache.set_key_added_callback(
        std::bind(&KeyAddedSink::on_key_added, &peer_added,
                  std::placeholders::_1, std::placeholders::_2));
    client_cache.set_key_added_callback(
        std::bind(&KeyAddedSink::on_key_added, &client_added,
                  std::placeholders::_1, std::placeholders::_2));

    CPPUNIT_ASSERT(peer_cache.add_identity(
        "test", "N_peer1", peer_identity.pem()));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), peer_added.events.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_peer1"), peer_added.events[0].first);
    CPPUNIT_ASSERT_EQUAL(peer_identity.fingerprint(),
                         peer_added.events[0].second);
    const std::optional<dqvn::PeerInfo> by_fp =
        peer_cache.identity_by_fingerprint("test", peer_identity.fingerprint());
    CPPUNIT_ASSERT(by_fp.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_peer1"), by_fp->id);
    CPPUNIT_ASSERT(!peer_cache.identity_by_fingerprint("test", "unknown").has_value());
    CPPUNIT_ASSERT(!peer_cache.identity_by_fingerprint(
                        "test", client_identity.fingerprint())
                        .has_value());

    CPPUNIT_ASSERT(peer_cache.add_identity("test", "N_peer2"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), peer_added.events.size());
    const TestIdentity pinned_peer;
    CPPUNIT_ASSERT(peer_cache.set_identity_pubkey(
        "test", "N_peer2", pinned_peer.pem()));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), peer_added.events.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_peer2"), peer_added.events[1].first);
    CPPUNIT_ASSERT_EQUAL(pinned_peer.fingerprint(), peer_added.events[1].second);
    CPPUNIT_ASSERT(peer_cache.clear_identity_pubkey("test", "N_peer2"));
    CPPUNIT_ASSERT(peer_cache.has_identity("test", "N_peer2"));
    CPPUNIT_ASSERT(peer_cache.identity_info("test", "N_peer2")->pubkey.empty());

    dqvn::ClientInfo client;
    client.id = "C_client1";
    client.pubkey = client_identity.pem();
    client.lastAddress = "192.0.2.1";
    CPPUNIT_ASSERT(client_cache.add("test", client));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), client_added.events.size());
    CPPUNIT_ASSERT_EQUAL(std::string("C_client1"), client_added.events[0].first);
    CPPUNIT_ASSERT_EQUAL(client_identity.fingerprint(),
                         client_added.events[0].second);
    const std::optional<dqvn::ClientInfo> client_by_fp =
        client_cache.client_by_fingerprint("test", client_identity.fingerprint());
    CPPUNIT_ASSERT(client_by_fp.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("C_client1"), client_by_fp->id);
    CPPUNIT_ASSERT(!client_cache.client_by_fingerprint("test", "unknown").has_value());

    dqvn::ClientInfo keyless;
    keyless.id = "C_client2";
    CPPUNIT_ASSERT(client_cache.add("test", keyless));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), client_added.events.size());
    CPPUNIT_ASSERT(client_cache.set_pubkey("test", "C_client2", peer_identity.pem()));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), client_added.events.size());
    CPPUNIT_ASSERT_EQUAL(std::string("C_client2"), client_added.events[1].first);
    CPPUNIT_ASSERT(client_cache.clear_pubkey("test", "C_client2"));
    CPPUNIT_ASSERT(client_cache.has("test", "C_client2"));
    CPPUNIT_ASSERT(client_cache.client_info("test", "C_client2")->pubkey.empty());
    CPPUNIT_ASSERT(client_cache.clear_pubkey("test", "C_client1"));
    CPPUNIT_ASSERT_EQUAL(std::string("192.0.2.1"),
                         client_cache.client_info("test", "C_client1")->lastAddress);

    const TestIdentity callsign_identity;
    CPPUNIT_ASSERT(callsign_store.add(callsign_identity.fingerprint(),
                                      callsign_identity.pem()));
    CPPUNIT_ASSERT(callsign_store.has(callsign_identity.fingerprint()));
    CPPUNIT_ASSERT(callsign_store.erase(callsign_identity.fingerprint()));
    CPPUNIT_ASSERT(!callsign_store.has(callsign_identity.fingerprint()));
    CPPUNIT_ASSERT(!fs::exists(
        callsign_store.key_path(callsign_identity.fingerprint())));
    // The store accepts the key again after its removal.
    CPPUNIT_ASSERT(callsign_store.add(callsign_identity.fingerprint(),
                                      callsign_identity.pem()));

    const std::shared_ptr<const dqvn::crypto::KeyPair> stored_key =
        callsign_keys.key_for_callsign("K1ABC");
    const std::optional<std::string> public_pem =
        callsign_keys.find_public_pem_by_fingerprint(stored_key->fingerprint_wire());
    CPPUNIT_ASSERT(public_pem.has_value());
    CPPUNIT_ASSERT_EQUAL(stored_key->public_key_pem(), *public_pem);
    CPPUNIT_ASSERT(!callsign_keys.find_public_pem_by_fingerprint(
                        peer_identity.fingerprint())
                        .has_value());
}

// Key lookups and keyResp_v1 handling accept a P-384 key in either PEM point
// encoding under the same normalized fingerprint, and reject an unsupported
// X25519 or RSA key.
void
KeyQueryHandlerSuite::testCompressedPemLookupAndLegacyRefusal()
{
    KeyCacheGuard guard;
    dqvn_test::TempDir scratch("dqvn-keyquery-p384-");
    dqvn::PeerCache peer_cache((scratch.path() / "peer-cache.json").string());
    dqvn::ClientCache client_cache((scratch.path() / "client-info.json").string());
    dqvn::CallsignPubKeyStore callsign_store(
        (scratch.path() / "callsign-pub").string());
    dqvn::CallsignKeyStore callsign_keys(
        (scratch.path() / "callsign-keys").string());

    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::string compressed_pem =
        dqvn_test::p384_compressed_public_pem(key);
    const std::string fingerprint = key.fingerprint_wire();
    CPPUNIT_ASSERT(compressed_pem != key.public_key_pem());

    CPPUNIT_ASSERT(peer_cache.add_identity("test", "N_peer1", compressed_pem));
    dqvn::ClientInfo client;
    client.id = "C_client1";
    client.pubkey = compressed_pem;
    CPPUNIT_ASSERT(client_cache.add("test", client));
    CPPUNIT_ASSERT(callsign_store.add(fingerprint, compressed_pem));

    const TestIdentity self_identity;
    const dqvn::ComponentState self = state_with_key("N_self1", self_identity);
    dqvn::KeyQueryHandler node_handler(dqvn::KeyQueryHandler::Role::node,
                                       self,
                                       "test",
                                       peer_cache,
                                       client_cache,
                                       &callsign_store,
                                       nullptr);

    const dqvn::KeyQueryHandler::LookupResult peer_by_id =
        node_handler.build_key_response("req-peer-id", node_req_id("N_peer1"));
    CPPUNIT_ASSERT(peer_by_id.found);
    CPPUNIT_ASSERT_EQUAL(fingerprint, peer_by_id.payload.fingerprint);
    CPPUNIT_ASSERT(peer_by_id.payload.validate().empty());
    const dqvn::KeyQueryHandler::LookupResult peer_by_fp =
        node_handler.build_key_response("req-peer-fp", node_req_fp(fingerprint));
    CPPUNIT_ASSERT(peer_by_fp.found);
    CPPUNIT_ASSERT_EQUAL(fingerprint, peer_by_fp.payload.fingerprint);
    const dqvn::KeyQueryHandler::LookupResult client_by_fp =
        node_handler.build_key_response("req-client-fp",
                                        client_req_fp(fingerprint));
    CPPUNIT_ASSERT(client_by_fp.found);
    CPPUNIT_ASSERT_EQUAL(fingerprint, client_by_fp.payload.fingerprint);
    const dqvn::KeyQueryHandler::LookupResult callsign_by_fp =
        node_handler.build_key_response("req-callsign-fp",
                                        callsign_req_fp(fingerprint));
    CPPUNIT_ASSERT(callsign_by_fp.found);
    CPPUNIT_ASSERT_EQUAL(fingerprint, callsign_by_fp.payload.fingerprint);

    // A client answers a callsign request from its CallsignKeyStore by the
    // normalized fingerprint.
    const TestIdentity client_self_identity;
    const dqvn::ComponentState client_self =
        state_with_key("C_self1", client_self_identity);
    dqvn::KeyQueryHandler client_handler(dqvn::KeyQueryHandler::Role::client,
                                         client_self,
                                         "test",
                                         peer_cache,
                                         client_cache,
                                         nullptr,
                                         &callsign_keys);
    const std::shared_ptr<const dqvn::crypto::KeyPair> client_key =
        callsign_keys.key_for_callsign("K1ABC");
    const dqvn::KeyQueryHandler::LookupResult client_callsign =
        client_handler.build_key_response(
            "req-client-callsign",
            callsign_req_fp(client_key->fingerprint_wire()));
    CPPUNIT_ASSERT(client_callsign.found);
    CPPUNIT_ASSERT_EQUAL(client_key->fingerprint_wire(),
                         client_callsign.payload.fingerprint);
    CPPUNIT_ASSERT_EQUAL(client_key->public_key_pem(),
                         client_callsign.payload.publicKey);

    // A compressed-PEM keyResp_v1 for a new node is accepted and cached with
    // the normalized fingerprint.
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    SendSink send;
    dqvn::KeyQueryManager manager(
        io,
        self,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        std::chrono::seconds(60));
    const dqvn::Message original = make_original("C_origin1");
    const TestIdentity origin_identity;
    const dqvn::ComponentState origin =
        state_with_key("N_origin1", origin_identity);
    const std::string req =
        manager.request_key(1,
                            make_key(dqvn::KeyIdentifier::Type::node,
                                     "N_peer2", std::string()),
                            original);
    const dqvn::Message resp = make_key_resp_message(
        origin, "N_local1", req, "node", "N_peer2", fingerprint,
        compressed_pem);
    const dqvn::KeyQueryHandler::ResponseResult result =
        node_handler.handle_key_response(resp, manager);
    CPPUNIT_ASSERT(result.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kAccepted);
    const std::optional<dqvn::PeerInfo> cached =
        peer_cache.identity_info("test", "N_peer2");
    CPPUNIT_ASSERT(cached.has_value());
    CPPUNIT_ASSERT_EQUAL(fingerprint,
                         dqvn::crypto::KeyPair::load_public_key_pem(cached->pubkey)
                             ->fingerprint_wire());
    const std::shared_ptr<const dqvn::crypto::KeyPair> parsed =
        dqvn::KeyCache::instance().peek("N_peer2");
    CPPUNIT_ASSERT(parsed);
    CPPUNIT_ASSERT_EQUAL(fingerprint, parsed->fingerprint_wire());

    // An unsupported X25519 keyResp_v1 and an RSA keyResp_v1 are dropped.
    const std::string x25519_fp = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(32, 0x77));
    const std::string req_x25519 =
        manager.request_key(2,
                            make_key(dqvn::KeyIdentifier::Type::node,
                                     "N_x255191", std::string()),
                            original);
    const dqvn::Message x25519_resp = make_key_resp_message(
        origin, "N_local1", req_x25519, "node", "N_x255191", x25519_fp,
        dqvn_test::unsupported_x25519_public_pem());
    const dqvn::KeyQueryHandler::ResponseResult x25519_result =
        node_handler.handle_key_response(x25519_resp, manager);
    CPPUNIT_ASSERT(x25519_result.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kDropped);
    CPPUNIT_ASSERT(x25519_result.detail.find("not a valid P-384 public key PEM")
                   != std::string::npos);
    CPPUNIT_ASSERT(!peer_cache.identity_info("test", "N_x255191").has_value());

    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::generate(2048);
    const std::string req_rsa =
        manager.request_key(3,
                            make_key(dqvn::KeyIdentifier::Type::node,
                                     "N_rsa1", std::string()),
                            original);
    const dqvn::Message rsa_resp = make_key_resp_message(
        origin, "N_local1", req_rsa, "node", "N_rsa1",
        rsa.fingerprint_wire(), rsa.public_key_pem());
    const dqvn::KeyQueryHandler::ResponseResult rsa_result =
        node_handler.handle_key_response(rsa_resp, manager);
    CPPUNIT_ASSERT(rsa_result.status
                   == dqvn::KeyQueryHandler::ResponseStatus::kDropped);
    CPPUNIT_ASSERT(rsa_result.detail.find("RSA is for LoTW certificates only")
                   != std::string::npos);
    CPPUNIT_ASSERT(!peer_cache.identity_info("test", "N_rsa1").has_value());
}
