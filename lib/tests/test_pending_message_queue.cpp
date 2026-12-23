// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Tests for the generic pending message queue and its key-query integration
// (T57a2, gh issue #108).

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
#include "PendingMessageQueue.h"
#include "ProtocolErrors.h"
#include "test_message_common.h"
#include "test_support.h"

using dqvn_test::make_test_state;
using dqvn_test::test_public_key_fingerprint;
using dqvn_test::test_public_key_pem;

namespace
{

dqvn::QueuedMessage
make_queued(const std::string& origin_id,
            uint64_t conn_id,
            bool from_client,
            const std::string& dedup_key,
            const std::vector<dqvn::KeyIdentifier>& keys)
{
    dqvn::ComponentState origin = make_test_state(origin_id);
    auto payload = std::make_unique<dqvn::CallsignSigningKeyPayload>();
    payload->publicKey = test_public_key_pem();
    payload->publicKeyFingerprint = test_public_key_fingerprint();
    dqvn::Message msg(std::move(payload), origin);
    msg.header_mutable().seenBy = {origin_id, "N_hop1"};

    return dqvn::QueuedMessage(
        msg, conn_id, from_client, dedup_key, keys);
}

dqvn::KeyIdentifier
callsign_key()
{
    dqvn::KeyIdentifier key;
    key.type = dqvn::KeyIdentifier::Type::callsign;
    key.fingerprint = test_public_key_fingerprint();
    return key;
}

dqvn::KeyIdentifier
node_key(const std::string& id)
{
    dqvn::KeyIdentifier key;
    key.type = dqvn::KeyIdentifier::Type::node;
    key.id = id;
    return key;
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

struct DequeueSink
{
    std::vector<dqvn::PendingDequeue> events;

    void on_dequeue(const dqvn::PendingDequeue& event)
    {
        events.push_back(event);
    }
};

std::size_t
find_key_req(const std::vector<dqvn::Message>& sent, const std::string& type)
{
    for (std::size_t i = 0; i < sent.size(); ++i) {
        const auto* payload =
            dynamic_cast<const dqvn::KeyReqPayload*>(&sent[i].payload());
        if (payload && payload->type == type)
            return i;
    }
    return sent.size();
}

} // namespace

class PendingMessageQueueSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(PendingMessageQueueSuite);
    CPPUNIT_TEST(testEnqueueSendsAllKeyReqsAndPreservesMessage);
    CPPUNIT_TEST(testDequeuesOnlyAfterAllKeysResolve);
    CPPUNIT_TEST(testAnyKeyErrorDequeuesImmediately);
    CPPUNIT_TEST(testEvictionIsLruAndCoalesces);
    CPPUNIT_TEST(testTimeoutMakesFinalAttempt);
    CPPUNIT_TEST(testDuplicateAndRejected);
    CPPUNIT_TEST(testNotifyKeyAvailableReleases);
    CPPUNIT_TEST_SUITE_END();

public:
    void testEnqueueSendsAllKeyReqsAndPreservesMessage();
    void testDequeuesOnlyAfterAllKeysResolve();
    void testAnyKeyErrorDequeuesImmediately();
    void testEvictionIsLruAndCoalesces();
    void testTimeoutMakesFinalAttempt();
    void testDuplicateAndRejected();
    void testNotifyKeyAvailableReleases();
};

CPPUNIT_TEST_SUITE_REGISTRATION(PendingMessageQueueSuite);

void
PendingMessageQueueSuite::testEnqueueSendsAllKeyReqsAndPreservesMessage()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink send;
    DequeueSink dequeue;
    dqvn::PendingMessageQueue queue(
        io,
        self,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        256,
        std::chrono::seconds(60),
        std::bind(&DequeueSink::on_dequeue, &dequeue, std::placeholders::_1));

    const std::vector<dqvn::KeyIdentifier> keys = {
        callsign_key(), node_key("N_signer1")};
    dqvn::QueuedMessage item = make_queued(
        "C_origin1", 42, true, "dedup-1", keys);
    const std::string original_wire = item.message.serialize();
    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kQueued
                   == queue.enqueue(item));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), queue.size());

    // All missing keys are requested immediately, before any response.
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), send.sent.size());
    CPPUNIT_ASSERT(find_key_req(send.sent, "callsign") < send.sent.size());
    CPPUNIT_ASSERT(find_key_req(send.sent, "node") < send.sent.size());
    CPPUNIT_ASSERT(dequeue.events.empty());

    // A response to one key is not enough to dequeue the message.
    const std::size_t callsign_index = find_key_req(send.sent, "callsign");
    queue.key_query_manager().on_response(
        send.sent[callsign_index].header().msgId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), queue.size());
    CPPUNIT_ASSERT(dequeue.events.empty());

    const std::size_t node_index = find_key_req(send.sent, "node");
    queue.key_query_manager().on_response(
        send.sent[node_index].header().msgId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), queue.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dequeue.events.size());
    const dqvn::PendingDequeue& event = dequeue.events[0];
    CPPUNIT_ASSERT(event.reason == dqvn::PendingDequeueReason::kKeysResolved);
    CPPUNIT_ASSERT(!event.final_attempt);
    CPPUNIT_ASSERT_EQUAL(original_wire, event.entry.message.serialize());
    CPPUNIT_ASSERT_EQUAL(uint64_t(42), event.entry.conn_id);
    CPPUNIT_ASSERT(event.entry.from_client);
    CPPUNIT_ASSERT_EQUAL(std::string("dedup-1"), event.entry.dedup_key);
    CPPUNIT_ASSERT(event.entry.entry_id != 0);
}

void
PendingMessageQueueSuite::testDequeuesOnlyAfterAllKeysResolve()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink send;
    DequeueSink dequeue;
    dqvn::PendingMessageQueue queue(
        io,
        self,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        256,
        std::chrono::seconds(60),
        std::bind(&DequeueSink::on_dequeue, &dequeue, std::placeholders::_1));

    const std::vector<dqvn::KeyIdentifier> keys = {node_key("N_one1"),
                                                   node_key("N_two1")};
    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kQueued
                   == queue.enqueue(make_queued(
                       "C_origin1", 1, false, "d1", keys)));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), send.sent.size());
    const std::string first_id = send.sent[0].header().msgId;
    const std::string second_id = send.sent[1].header().msgId;
    queue.key_query_manager().on_response(first_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), queue.size());
    queue.key_query_manager().on_response(second_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), queue.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dequeue.events.size());
    CPPUNIT_ASSERT(dequeue.events[0].reason
                   == dqvn::PendingDequeueReason::kKeysResolved);
}

void
PendingMessageQueueSuite::testAnyKeyErrorDequeuesImmediately()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink send;
    DequeueSink dequeue;
    dqvn::PendingMessageQueue queue(
        io,
        self,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        256,
        std::chrono::seconds(60),
        std::bind(&DequeueSink::on_dequeue, &dequeue, std::placeholders::_1));

    const std::vector<dqvn::KeyIdentifier> keys = {node_key("N_one1"),
                                                   node_key("N_two1")};
    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kQueued
                   == queue.enqueue(make_queued(
                       "C_origin1", 1, true, "d1", keys)));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), send.sent.size());
    const std::string first_id = send.sent[0].header().msgId;
    const std::string second_id = send.sent[1].header().msgId;

    CPPUNIT_ASSERT(queue.key_query_manager().on_error(
        first_id, dqvn::ERR_KEY_UNAVAILABLE, "no such key"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), queue.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dequeue.events.size());
    CPPUNIT_ASSERT(dequeue.events[0].reason
                   == dqvn::PendingDequeueReason::kKeyError);
    CPPUNIT_ASSERT(dequeue.events[0].final_attempt);
    CPPUNIT_ASSERT(dequeue.events[0].detail.find("211") != std::string::npos);
    CPPUNIT_ASSERT(dequeue.events[0].detail.find("no such key")
                   != std::string::npos);

    // The other request remains outstanding but its waiter is gone.
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         queue.key_query_manager().outstanding_count());
    CPPUNIT_ASSERT(queue.key_query_manager().on_response(second_id));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dequeue.events.size());
}

void
PendingMessageQueueSuite::testEvictionIsLruAndCoalesces()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink send;
    DequeueSink dequeue;
    dqvn::PendingMessageQueue queue(
        io,
        self,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        2,
        std::chrono::seconds(60),
        std::bind(&DequeueSink::on_dequeue, &dequeue, std::placeholders::_1));

    const dqvn::KeyIdentifier key = callsign_key();
    for (int i = 0; i < 2; ++i) {
        CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kQueued
                       == queue.enqueue(make_queued(
                           "C_origin1", static_cast<uint64_t>(i),
                           false, "d" + std::to_string(i), {key})));
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), send.sent.size());

    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kQueued
                   == queue.enqueue(make_queued(
                       "C_origin1", 2, false, "d2", {key})));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), queue.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), send.sent.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dequeue.events.size());
    CPPUNIT_ASSERT(dequeue.events[0].reason
                   == dqvn::PendingDequeueReason::kEvicted);
    CPPUNIT_ASSERT(dequeue.events[0].final_attempt);
    CPPUNIT_ASSERT_EQUAL(std::string("queue limit reached"),
                         dequeue.events[0].detail);
    CPPUNIT_ASSERT_EQUAL(uint64_t(0), dequeue.events[0].entry.conn_id);

    CPPUNIT_ASSERT(queue.key_query_manager().on_response(
        send.sent[0].header().msgId));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), queue.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), dequeue.events.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), dequeue.events[1].entry.conn_id);
    CPPUNIT_ASSERT_EQUAL(uint64_t(2), dequeue.events[2].entry.conn_id);
    CPPUNIT_ASSERT(dequeue.events[1].reason
                   == dqvn::PendingDequeueReason::kKeysResolved);
    CPPUNIT_ASSERT(!dequeue.events[1].final_attempt);
    CPPUNIT_ASSERT(dequeue.events[2].reason
                   == dqvn::PendingDequeueReason::kKeysResolved);
}

void
PendingMessageQueueSuite::testTimeoutMakesFinalAttempt()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink send;
    DequeueSink dequeue;
    dqvn::PendingMessageQueue queue(
        io,
        self,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        256,
        std::chrono::seconds(1),
        std::bind(&DequeueSink::on_dequeue, &dequeue, std::placeholders::_1));

    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kQueued
                   == queue.enqueue(make_queued(
                       "C_origin1", 7, false, "d1", {callsign_key()})));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), send.sent.size());
    io.run_for(std::chrono::seconds(2));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), queue.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dequeue.events.size());
    const dqvn::PendingDequeue& event = dequeue.events[0];
    CPPUNIT_ASSERT(event.reason == dqvn::PendingDequeueReason::kTimeout);
    CPPUNIT_ASSERT(event.final_attempt);
    CPPUNIT_ASSERT_EQUAL(std::string("timed out"), event.detail);
    CPPUNIT_ASSERT_EQUAL(uint64_t(7), event.entry.conn_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0),
                         queue.key_query_manager().outstanding_count());
    // A dequeued entry still carrying its queue id cannot be re-enqueued.
    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kRejected
                   == queue.enqueue(dequeue.events[0].entry));
    CPPUNIT_ASSERT(queue.empty());
}

void
PendingMessageQueueSuite::testDuplicateAndRejected()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink send;
    DequeueSink dequeue;
    dqvn::PendingMessageQueue queue(
        io,
        self,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        256,
        std::chrono::seconds(60),
        std::bind(&DequeueSink::on_dequeue, &dequeue, std::placeholders::_1));

    const std::vector<dqvn::KeyIdentifier> keys = {callsign_key()};
    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kQueued
                   == queue.enqueue(make_queued(
                       "C_origin1", 1, false, "same", keys)));
    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kDuplicate
                   == queue.enqueue(make_queued(
                       "C_origin1", 2, false, "same", keys)));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), queue.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), send.sent.size());

    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kQueued
                   == queue.enqueue(make_queued(
                       "C_origin1", 3, false, "other", keys)));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), queue.size());

    dqvn::QueuedMessage no_keys = make_queued(
        "C_origin1", 4, false, "none", {});
    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kRejected
                   == queue.enqueue(no_keys));

    dqvn::KeyIdentifier invalid = callsign_key();
    invalid.id = "N_not_allowed";
    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kRejected
                   == queue.enqueue(make_queued(
                       "C_origin1", 5, false, "invalid", {invalid})));

    dqvn::PendingMessageQueue zero_bound(
        io,
        self,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        0,
        std::chrono::seconds(60),
        std::bind(&DequeueSink::on_dequeue, &dequeue, std::placeholders::_1));
    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kRejected
                   == zero_bound.enqueue(make_queued(
                       "C_origin1", 6, false, "zero", keys)));
}

void
PendingMessageQueueSuite::testNotifyKeyAvailableReleases()
{
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const dqvn::ComponentState self = make_test_state("N_local1");
    SendSink send;
    DequeueSink dequeue;
    dqvn::PendingMessageQueue queue(
        io,
        self,
        std::bind(&SendSink::send, &send, std::placeholders::_1),
        256,
        std::chrono::seconds(60),
        std::bind(&DequeueSink::on_dequeue, &dequeue, std::placeholders::_1));

    const dqvn::KeyIdentifier key = callsign_key();
    CPPUNIT_ASSERT(dqvn::PendingMessageQueue::EnqueueResult::kQueued
                   == queue.enqueue(make_queued(
                       "C_origin1", 8, true, "d1", {key})));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), send.sent.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), queue.notify_key_available(key));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), queue.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dequeue.events.size());
    CPPUNIT_ASSERT(dequeue.events[0].reason
                   == dqvn::PendingDequeueReason::kKeysResolved);
    CPPUNIT_ASSERT(!dequeue.events[0].final_attempt);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0),
                         queue.key_query_manager().outstanding_count());
}
