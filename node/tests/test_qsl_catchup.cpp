// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

// Tests for node QSL subscription delivery and catch-up (T58, issue #99):
// local-envelope payload construction, pattern filtering, inclusive after,
// superseded record return, mixed old/new ordering, fresh header issuedAt with
// old payload updatedAt, live notifications after catch-up, queue backpressure
// without middle drops, and disconnect cleanup.

#include "test_node_common.h"

#include <boost/asio/error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/system/error_code.hpp>

#include <Base64.h>
#include <Bytes.h>
#include <ComponentState.h>
#include <Message.h>
#include <Qsl.h>
#include <QslDelivery.h>
#include <QslRecordStore.h>
#include <Subscription.h>
#include <Util.h>
#include <WriteQueue.h>
#include <crypto/Ed25519KeyPair.h>

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

using Ed25519KeyPair = dqvn::crypto::Ed25519KeyPair;
using namespace dqvn_node_test;

namespace
{

std::string
decode_payload(const std::string& frame)
{
    const nlohmann::json header = nlohmann::json::parse(frame);
    const std::vector<uint8_t> raw =
        dqvn::Base64::decode(header.at("payload").get<std::string>());
    return std::string(raw.begin(), raw.end());
}

std::shared_ptr<dqvn::crypto::KeyPair>
generate_key()
{
    return std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
}

std::string
sign_text(const dqvn::crypto::KeyPair& key, const std::string& text)
{
    const std::vector<uint8_t> data(text.begin(), text.end());
    return dqvn::Base64::encode_urlsafe(key.sign(data));
}

dqvn::QslBody
make_body(const std::string& call1,
          const std::string& call2,
          const std::string& date,
          int64_t rev1 = 0,
          int64_t rev2 = 0)
{
    dqvn::QslBody qsl;
    qsl.qsoDateUtc = date;
    qsl.call1.callsign = call1;
    qsl.call1.band = "80m";
    qsl.call1.mode = "SSB";
    qsl.call1.revision = rev1;
    qsl.call1.awards = {{"usState", "CT"}};
    qsl.call2.callsign = call2;
    qsl.call2.band = "80m";
    qsl.call2.mode = "SSB";
    qsl.call2.revision = rev2;
    qsl.call2.awards = {{"usState", "NY"}};
    return qsl;
}

dqvn::QslSignedByEntry
make_signer(const dqvn::crypto::KeyPair& key,
            const std::string& node_id,
            const std::string& signed_text,
            const std::string& signature_tag = std::string())
{
    dqvn::QslSignedByEntry entry;
    entry.nodeId = node_id;
    entry.signature = signature_tag.empty() ? sign_text(key, signed_text)
                                            : signature_tag;
    entry.nodePublicKeyFingerprint = key.fingerprint_wire();
    return entry;
}

dqvn::QslRecord
make_record(const dqvn::crypto::KeyPair& node_key,
            const std::string& node_id,
            const dqvn::QslBody& body,
            int64_t updated_at)
{
    dqvn::QslRecord record;
    record.recordVersion = dqvn::QslRecord::kCurrentRecordVersion;
    record.qsl = body;
    record.qslRecordId = dqvn::qsl_record_id(body).hex;
    record.rawQsl = dqvn::canonical_qsl_bytes(body);
    record.signedBy.push_back(
        make_signer(node_key, node_id, record.rawQsl));
    record.firstSeenAt = updated_at;
    record.updatedAt = updated_at;
    return record;
}

struct FakeSubscriptions
{
    std::map<uint64_t, std::vector<std::string>> patterns;

    std::set<uint64_t> operator()(const std::string& callsign) const
    {
        std::set<uint64_t> matched;
        for (const auto& entry : patterns) {
            for (const std::string& pattern : entry.second) {
                if (dqvn::callsign_matches_pattern(pattern, callsign)) {
                    matched.insert(entry.first);
                    break;
                }
            }
        }
        return matched;
    }
};

struct FakeSender
{
    boost::asio::io_context* io = nullptr;
    bool manual = false;
    int no_buffer_once = 0;
    std::map<uint64_t, std::vector<dqvn::Message>> sent;
    std::deque<dqvn::WriteQueue::WriteCallback> pending;

    bool send(uint64_t conn_id,
              const dqvn::Message& msg,
              dqvn::WriteQueue::WriteCallback cb)
    {
        if (no_buffer_once > 0) {
            no_buffer_once--;
            boost::asio::post(*io, [cb]() {
                cb(boost::asio::error::make_error_code(
                       boost::asio::error::no_buffer_space),
                   0);
            });
            return true;
        }
        sent[conn_id].push_back(msg);
        if (manual) {
            pending.push_back(std::move(cb));
            return true;
        }
        boost::asio::post(*io, [cb]() {
            boost::system::error_code ec;
            cb(ec, 0);
        });
        return true;
    }

    void complete_one()
    {
        CPPUNIT_ASSERT(!pending.empty());
        dqvn::WriteQueue::WriteCallback cb = std::move(pending.front());
        pending.pop_front();
        boost::system::error_code ec;
        cb(ec, 0);
    }

    void complete_all()
    {
        while (!pending.empty())
            complete_one();
    }
};

// Return the payload updatedAt values of every frame sent to `conn_id`, in
// delivery order.
std::vector<int64_t>
sent_updated_ats(const FakeSender& sender, uint64_t conn_id)
{
    std::vector<int64_t> values;
    const auto it = sender.sent.find(conn_id);
    if (it == sender.sent.end())
        return values;
    for (const dqvn::Message& msg : it->second) {
        const auto& payload =
            static_cast<const dqvn::QslPayload&>(msg.payload());
        CPPUNIT_ASSERT(payload.updatedAt.has_value());
        values.push_back(*payload.updatedAt);
    }
    return values;
}

std::string
wire_id(const dqvn::QslRecord& record)
{
    return dqvn::qsl_record_id(record.qsl).wire;
}

void
assert_values(const std::vector<int64_t>& actual,
              std::initializer_list<int64_t> expected)
{
    CPPUNIT_ASSERT_EQUAL(expected.size(), actual.size());
    std::size_t i = 0;
    for (int64_t value : expected) {
        CPPUNIT_ASSERT_EQUAL(value, actual[i]);
        ++i;
    }
}

std::vector<std::string>
sent_qsl_ids(const FakeSender& sender, uint64_t conn_id)
{
    std::vector<std::string> values;
    const auto it = sender.sent.find(conn_id);
    if (it == sender.sent.end())
        return values;
    for (const dqvn::Message& msg : it->second) {
        const auto& payload =
            static_cast<const dqvn::QslPayload&>(msg.payload());
        values.push_back(payload.id);
    }
    return values;
}

} // namespace

class QslDeliverySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslDeliverySuite);
    CPPUNIT_TEST(testPatternFilteringAndAfterInclusive);
    CPPUNIT_TEST(testSupersededRecordsReturned);
    CPPUNIT_TEST(testMixedOldNewOrderAndFreshIssuedAt);
    CPPUNIT_TEST(testMergedPayloadAndLiveDelivery);
    CPPUNIT_TEST(testBackpressureQueuesAllFrames);
    CPPUNIT_TEST(testNoBufferRetryDoesNotDrop);
    CPPUNIT_TEST(testDisconnectCleanup);
    CPPUNIT_TEST(testInterruptedCatchupResume);
    CPPUNIT_TEST(testMaxSignaturesSplitsDelivery);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testPatternFilteringAndAfterInclusive();
    void testSupersededRecordsReturned();
    void testMixedOldNewOrderAndFreshIssuedAt();
    void testMergedPayloadAndLiveDelivery();
    void testBackpressureQueuesAllFrames();
    void testNoBufferRetryDoesNotDrop();
    void testDisconnectCleanup();
    void testInterruptedCatchupResume();
    void testMaxSignaturesSplitsDelivery();

private:
    std::unique_ptr<dqvn_test::TempDir> dir_;
    std::unique_ptr<boost::asio::io_context> io_;
    std::shared_ptr<dqvn::crypto::KeyPair> node_key_;
    std::unique_ptr<dqvn::ComponentState> node_;
    std::unique_ptr<dqvn::QslRecordStore> store_;
    std::unique_ptr<FakeSubscriptions> subscriptions_;
    std::shared_ptr<FakeSender> sender_;
    std::unique_ptr<dqvn::QslDelivery> delivery_;

    void reset_harness();
    void drain_io();
    dqvn::QslRecord add_record(const dqvn::QslBody& body, int64_t updated_at);
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslDeliverySuite);

void
QslDeliverySuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-qsl-delivery-");
    reset_harness();
}

void
QslDeliverySuite::tearDown()
{
    delivery_.reset();
    sender_.reset();
    subscriptions_.reset();
    store_.reset();
    node_.reset();
    io_.reset();
    node_key_.reset();
    dir_.reset();
}

void
QslDeliverySuite::reset_harness()
{
    delivery_.reset();
    sender_.reset();
    subscriptions_.reset();
    store_.reset();
    node_.reset();
    io_.reset();

    io_ = std::make_unique<boost::asio::io_context>();
    node_key_ = generate_key();
    node_ = std::make_unique<dqvn::ComponentState>("N_delivernode1");
    node_->set_keypair(node_key_);
    store_ = std::make_unique<dqvn::QslRecordStore>(
        (dir_->path() / "qsls").string());
    subscriptions_ = std::make_unique<FakeSubscriptions>();
    sender_ = std::make_shared<FakeSender>();
    sender_->io = io_.get();
    delivery_ = std::make_unique<dqvn::QslDelivery>(
        *io_, *node_, *store_,
        std::bind(&FakeSubscriptions::operator(), subscriptions_.get(),
                  std::placeholders::_1));
    delivery_->set_sender(
        std::bind(&FakeSender::send, sender_.get(), std::placeholders::_1,
                  std::placeholders::_2, std::placeholders::_3));
}

void
QslDeliverySuite::drain_io()
{
    io_->restart();
    io_->run();
}

dqvn::QslRecord
QslDeliverySuite::add_record(const dqvn::QslBody& body, int64_t updated_at)
{
    dqvn::QslRecord record =
        make_record(*node_key_, "N_delivernode1", body, updated_at);
    store_->create(record);
    const std::optional<dqvn::QslRecord> stored =
        store_->load(record.qslRecordId);
    CPPUNIT_ASSERT(stored.has_value());
    return *stored;
}

void
QslDeliverySuite::testPatternFilteringAndAfterInclusive()
{
    // K1ABC/W2DEF, A1XYZ/K1ABC (K1ABC in call2), and W1AW/W2DEF (no match).
    const dqvn::QslRecord first =
        add_record(make_body("K1ABC", "W2DEF", "2026-04-10"), 100);
    const dqvn::QslRecord second =
        add_record(make_body("A1XYZ", "K1ABC", "2026-04-10"), 200);
    const dqvn::QslRecord other =
        add_record(make_body("W1AW", "W2DEF", "2026-04-10"), 300);

    delivery_->start_catchup(1, {"K1ABC"}, 0);
    drain_io();
    const std::vector<std::string> ids = sent_qsl_ids(*sender_, 1);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), ids.size());
    CPPUNIT_ASSERT_EQUAL(wire_id(first), ids[0]);
    CPPUNIT_ASSERT_EQUAL(wire_id(second), ids[1]);
    CPPUNIT_ASSERT(std::find(ids.begin(), ids.end(), wire_id(other))
                   == ids.end());

    delivery_->start_catchup(2, {"W2DEF"}, 0);
    drain_io();
    const std::vector<std::string> w2 = sent_qsl_ids(*sender_, 2);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), w2.size());
    CPPUNIT_ASSERT_EQUAL(wire_id(first), w2[0]);
    CPPUNIT_ASSERT_EQUAL(wire_id(other), w2[1]);

    // after is inclusive on stored updatedAt; after=0 is no filter.
    delivery_->start_catchup(3, {"K1ABC"}, 100);
    drain_io();
    assert_values(sent_updated_ats(*sender_, 3), {100, 200});

    delivery_->start_catchup(4, {"K1ABC"}, 200);
    drain_io();
    assert_values(sent_updated_ats(*sender_, 4), {200});

    delivery_->start_catchup(5, {"K1ABC"}, 201);
    drain_io();
    CPPUNIT_ASSERT(sender_->sent.find(5) == sender_->sent.end());

    delivery_->start_catchup(6, {"K1ABC"}, 0);
    drain_io();
    assert_values(sent_updated_ats(*sender_, 6), {100, 200});
}

void
QslDeliverySuite::testSupersededRecordsReturned()
{
    const dqvn::QslRecord older =
        add_record(make_body("K1ABC", "W2DEF", "2026-04-10", 0, 0), 100);
    const dqvn::QslRecord newer =
        add_record(make_body("K1ABC", "W2DEF", "2026-04-10", 1, 0), 200);
    CPPUNIT_ASSERT(older.qslRecordId != newer.qslRecordId);

    delivery_->start_catchup(1, {"K1ABC"}, 0);
    drain_io();
    const std::vector<std::string> ids = sent_qsl_ids(*sender_, 1);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), ids.size());
    CPPUNIT_ASSERT_EQUAL(wire_id(older), ids[0]);
    CPPUNIT_ASSERT_EQUAL(wire_id(newer), ids[1]);
}

void
QslDeliverySuite::testMixedOldNewOrderAndFreshIssuedAt()
{
    const dqvn::QslRecord old_record =
        add_record(make_body("K1ABC", "W2DEF", "2026-04-10"), 100);
    const dqvn::QslRecord middle =
        add_record(make_body("K1ABC", "W2DEF", "2026-04-11"), 200);
    const dqvn::QslRecord recent =
        add_record(make_body("K1ABC", "W2DEF", "2026-04-12"), 300);
    subscriptions_->patterns[1] = {"K1ABC"};

    // Catch-up snapshot is ascending by (updatedAt, qsl id), regardless of
    // record id order on disk.
    delivery_->start_catchup(1, {"K1ABC"}, 0);
    // A live update after the snapshot is appended after it.
    const dqvn::QslSignedByEntry extra =
        make_signer(*node_key_, "N_extranode1",
                    store_->load(old_record.qslRecordId)->rawQsl,
                    "c2lnbmF0dXJlMg");
    store_->add_signature(old_record.qslRecordId, extra,
                          dqvn::QslRecordStore::SignatureState::verified, 400);
    delivery_->on_record_changed(old_record.qslRecordId);
    drain_io();

    assert_values(sent_updated_ats(*sender_, 1), {100, 200, 300, 400});
    const std::vector<std::string> ids = sent_qsl_ids(*sender_, 1);
    CPPUNIT_ASSERT_EQUAL(wire_id(old_record), ids[0]);
    CPPUNIT_ASSERT_EQUAL(wire_id(middle), ids[1]);
    CPPUNIT_ASSERT_EQUAL(wire_id(recent), ids[2]);
    CPPUNIT_ASSERT_EQUAL(wire_id(old_record), ids[3]);

    // Every delivered frame is freshly originated with a current header
    // issuedAt, even when the payload carries an old updatedAt, and passes
    // inbound clock-skew validation.
    const int64_t now = dqvn::now();
    for (const dqvn::Message& msg : sender_->sent.at(1)) {
        CPPUNIT_ASSERT(std::llabs(msg.header().issuedAt - now) <= 60);
        CPPUNIT_ASSERT_EQUAL(std::string("qsl_v1"), msg.header().msgType);
        CPPUNIT_ASSERT_EQUAL(std::string("*"), msg.header().dest);
        CPPUNIT_ASSERT_NO_THROW(
            msg.validate_incoming(*node_key_, "C_client1", 60,
                                  "N_delivernode1"));
    }
    const auto& old_payload =
        static_cast<const dqvn::QslPayload&>(sender_->sent.at(1)[0].payload());
    CPPUNIT_ASSERT_EQUAL(int64_t(100), *old_payload.updatedAt);
}

void
QslDeliverySuite::testMergedPayloadAndLiveDelivery()
{
    const dqvn::QslBody body = make_body("K1ABC", "W2DEF", "2026-04-10", 2, 3);
    const dqvn::QslRecord base =
        add_record(body, 100);
    const dqvn::QslSignedByEntry second = make_signer(
        *node_key_, "N_secondnode1", base.rawQsl, "c2lnbmF0dXJlMg");
    store_->add_signature(base.qslRecordId, second,
                          dqvn::QslRecordStore::SignatureState::verified, 200);
    dqvn::QslAdvisory advisory;
    advisory.reason = "revision_conflict";
    advisory.resubmit = {"K1ABC"};
    advisory.revision = {2};
    const std::string advisory_text =
        dqvn::qsl_record_id(body).wire + "|"
        + dqvn::canonical_advisory_bytes(advisory);
    const dqvn::QslSignedByEntry advisory_signer =
        make_signer(*node_key_, "N_advisory1", advisory_text,
                    "c2lnbmF0dXJlMw");
    store_->add_advisory_signature(
        base.qslRecordId, advisory, advisory_signer,
        dqvn::QslRecordStore::SignatureState::verified, 300);

    subscriptions_->patterns[1] = {"K1ABC"};
    subscriptions_->patterns[2] = {"W1AW"};  // not subscribed to this contact

    delivery_->on_record_changed(base.qslRecordId);
    drain_io();

    CPPUNIT_ASSERT(sender_->sent.find(2) == sender_->sent.end());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sender_->sent.at(1).size());
    const dqvn::Message& msg = sender_->sent.at(1)[0];
    const auto& payload =
        static_cast<const dqvn::QslPayload&>(msg.payload());
    CPPUNIT_ASSERT_EQUAL(dqvn::qsl_record_id(body).wire, payload.id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), payload.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), payload.advisories.size());
    CPPUNIT_ASSERT(payload.updatedAt.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(300), *payload.updatedAt);
    CPPUNIT_ASSERT_EQUAL(int64_t(2), payload.qsl.call1.revision);
    CPPUNIT_ASSERT_EQUAL(int64_t(3), payload.qsl.call2.revision);
    CPPUNIT_ASSERT_NO_THROW(
        msg.validate_incoming(*node_key_, "C_client1", 60, "N_delivernode1"));
}

void
QslDeliverySuite::testBackpressureQueuesAllFrames()
{
    sender_->manual = true;
    std::vector<dqvn::QslRecord> records;
    for (int i = 1; i <= 12; ++i) {
        const std::string date =
            "2026-04-" + (i < 10 ? std::string("0") : std::string(""))
            + std::to_string(i);
        records.push_back(
            add_record(make_body("K1ABC", "W2DEF", date), 100 + i));
    }

    delivery_->start_catchup(1, {"K1ABC"}, 0);
    CPPUNIT_ASSERT_EQUAL(std::size_t(12), delivery_->queued_frame_count(1));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sender_->pending.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sender_->sent.at(1).size());
    CPPUNIT_ASSERT_EQUAL(int64_t(101), *static_cast<const dqvn::QslPayload&>(
                                           sender_->sent.at(1)[0].payload())
                                           .updatedAt);

    // Completing one write releases exactly the next frame; no middle drop.
    for (std::size_t i = 0; i < 12; ++i) {
        CPPUNIT_ASSERT_EQUAL(std::size_t(12 - i),
                             delivery_->queued_frame_count(1));
        sender_->complete_one();
    }
    drain_io();
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), delivery_->queued_frame_count(1));
    CPPUNIT_ASSERT_EQUAL(std::size_t(12), sender_->sent.at(1).size());
    const std::vector<int64_t> values = sent_updated_ats(*sender_, 1);
    for (std::size_t i = 0; i < 12; ++i)
        CPPUNIT_ASSERT_EQUAL(int64_t(101 + i), values[i]);
    CPPUNIT_ASSERT_EQUAL(uint64_t(12), delivery_->stats().catchup_frames_queued);
    CPPUNIT_ASSERT_EQUAL(uint64_t(12), delivery_->stats().frames_sent);
}

void
QslDeliverySuite::testNoBufferRetryDoesNotDrop()
{
    const dqvn::QslRecord record =
        add_record(make_body("K1ABC", "W2DEF", "2026-04-10"), 100);
    sender_->no_buffer_once = 1;

    delivery_->start_catchup(1, {"K1ABC"}, 0);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), delivery_->queued_frame_count(1));
    drain_io();
    // The first send reported no_buffer_space; the retry timer resends the
    // same frame once and only then advances.
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), delivery_->queued_frame_count(1));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sender_->sent.at(1).size());
    CPPUNIT_ASSERT_EQUAL(wire_id(record), sent_qsl_ids(*sender_, 1)[0]);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), delivery_->stats().frames_sent);
}

void
QslDeliverySuite::testDisconnectCleanup()
{
    sender_->manual = true;
    for (int i = 1; i <= 5; ++i) {
        const std::string date =
            "2026-04-0" + std::to_string(i);
        add_record(make_body("K1ABC", "W2DEF", date), 100 + i);
    }
    delivery_->start_catchup(1, {"K1ABC"}, 0);
    CPPUNIT_ASSERT_EQUAL(std::size_t(5), delivery_->queued_frame_count(1));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sender_->sent.at(1).size());

    delivery_->drop_connection(1);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), delivery_->queued_frame_count(1));
    // A late write completion for the in-flight frame causes no more sends.
    sender_->complete_one();
    drain_io();
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sender_->sent.at(1).size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), delivery_->stats().connections_dropped);
}

void
QslDeliverySuite::testInterruptedCatchupResume()
{
    sender_->manual = true;
    const dqvn::QslRecord first =
        add_record(make_body("K1ABC", "W2DEF", "2026-04-10"), 100);
    const dqvn::QslRecord second =
        add_record(make_body("K1ABC", "W2DEF", "2026-04-11"), 200);
    const dqvn::QslRecord third =
        add_record(make_body("K1ABC", "W2DEF", "2026-04-12"), 300);

    delivery_->start_catchup(1, {"K1ABC"}, 0);
    sender_->complete_one();  // client processes first frame (updatedAt 100)
    const int64_t cursor = *static_cast<const dqvn::QslPayload&>(
                               sender_->sent.at(1)[0].payload())
                               .updatedAt;
    CPPUNIT_ASSERT_EQUAL(int64_t(100), cursor);
    delivery_->drop_connection(1);

    // Reconnect with after = cursor (inclusive) or cursor - skew: the first
    // record is resent as overlap and the remaining records are not skipped.
    delivery_->start_catchup(2, {"K1ABC"}, cursor - 86400);
    sender_->complete_all();
    drain_io();
    const std::vector<std::string> resumed = sent_qsl_ids(*sender_, 2);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), resumed.size());
    CPPUNIT_ASSERT_EQUAL(wire_id(first), resumed[0]);
    CPPUNIT_ASSERT_EQUAL(wire_id(second), resumed[1]);
    CPPUNIT_ASSERT_EQUAL(wire_id(third), resumed[2]);
}

void
QslDeliverySuite::testMaxSignaturesSplitsDelivery()
{
    const dqvn::QslRecord base =
        add_record(make_body("K1ABC", "W2DEF", "2026-04-10"), 100);
    const std::string& raw = base.rawQsl;

    // Add five more top-level signatures (six total) with distinct node ids.
    for (int i = 0; i < 5; ++i) {
        const dqvn::QslSignedByEntry extra = make_signer(
            *node_key_, "N_extra" + std::to_string(i), raw);
        store_->add_signature(base.qslRecordId, extra,
                              dqvn::QslRecordStore::SignatureState::verified,
                              200 + i);
    }
    // Add three advisory signatures under the same advisory identity.
    dqvn::QslAdvisory advisory;
    advisory.reason = "revision_conflict";
    advisory.resubmit = {"K1ABC"};
    advisory.revision = {0};
    const std::string advisory_text =
        dqvn::qsl_record_id(base.qsl).wire + "|"
        + dqvn::canonical_advisory_bytes(advisory);
    for (int i = 0; i < 3; ++i) {
        const dqvn::QslSignedByEntry extra = make_signer(
            *node_key_, "N_adv" + std::to_string(i), advisory_text);
        store_->add_advisory_signature(
            base.qslRecordId, advisory, extra,
            dqvn::QslRecordStore::SignatureState::verified, 300 + i);
    }

    // Deliver with a bound of 2 signatures per frame: 6 top-level + 3
    // advisory signatures must arrive across multiple frames, none dropped.
    dqvn::QslDelivery limited(*io_, *node_, *store_,
                              dqvn::QslDelivery::ConnectionLookup(), 2);
    auto sender = std::make_shared<FakeSender>();
    sender->io = io_.get();
    limited.set_sender(
        std::bind(&FakeSender::send, sender.get(), std::placeholders::_1,
                  std::placeholders::_2, std::placeholders::_3));
    limited.start_catchup(1, {"K1ABC"}, 0);
    drain_io();

    CPPUNIT_ASSERT_EQUAL(std::size_t(6), sender->sent.at(1).size());
    std::set<std::string> top_ids;
    std::set<std::string> advisory_ids;
    for (const dqvn::Message& msg : sender->sent.at(1)) {
        const auto& payload =
            static_cast<const dqvn::QslPayload&>(msg.payload());
        std::size_t count = payload.signedBy.size();
        for (const dqvn::SignedByEntry& entry : payload.signedBy)
            top_ids.insert(entry.id);
        for (const dqvn::QslAdvisoryEntry& advisory_entry : payload.advisories) {
            count += advisory_entry.signedBy.size();
            for (const dqvn::SignedByEntry& entry : advisory_entry.signedBy)
                advisory_ids.insert(entry.id);
        }
        CPPUNIT_ASSERT(count <= 2);
        CPPUNIT_ASSERT(!payload.signedBy.empty());
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(6), top_ids.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), advisory_ids.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(6), limited.stats().catchup_frames_queued);
    CPPUNIT_ASSERT_EQUAL(uint64_t(6), limited.stats().frames_sent);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), limited.queued_frame_count(1));
}

namespace
{

std::string
write_catchup_config(const TempConfigHome& home)
{
    const std::string config_path = home.path() + "/catchup-config.jsonc";
    nlohmann::json config;
    config["network"] = "test";
    config["node"] = {
        {"advertiseAddr", nlohmann::json::array({"203.0.113.9:16230"})},
        {"storeMinFreeMiB", 0},
        {"submissionsDir", home.path() + "/submissions"},
        {"qslStateDir", home.path() + "/qsl-state"},
        {"qslsDir", home.path() + "/qsls"},
    };
    config["networks"] = nlohmann::json::array({test_network_params()});
    write_file(config_path, config.dump(2) + "\n");
    return config_path;
}

} // namespace

class NodeQslCatchupSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NodeQslCatchupSuite);
    CPPUNIT_TEST(testSubscribeReqCatchupDeliversOldRecord);
    CPPUNIT_TEST(testLiveDeliveryFromReceivedQsl);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSubscribeReqCatchupDeliversOldRecord();
    void testLiveDeliveryFromReceivedQsl();
};

CPPUNIT_TEST_SUITE_REGISTRATION(NodeQslCatchupSuite);

void
NodeQslCatchupSuite::testSubscribeReqCatchupDeliversOldRecord()
{
    TempConfigHome home;
    const std::string config_path = write_catchup_config(home);
    const std::string qsls_dir = home.path() + "/qsls";

    const std::shared_ptr<dqvn::crypto::KeyPair> signer = generate_key();
    const dqvn::QslBody body = make_body("K1ABC", "W2DEF", "2026-04-10");
    const dqvn::QslRecord stored =
        make_record(*signer, "N_signernode1", body, 1700000000);
    {
        dqvn::QslRecordStore store(qsls_dir);
        store.create(stored);
    }

    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    TcpClient client(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    const std::string hello = client.recv_line();
    const nlohmann::json hello_header = nlohmann::json::parse(hello);
    CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                         hello_header.at("msgType").get<std::string>());
    const std::string node_id = hello_header.at("src").get<std::string>();
    const nlohmann::json hello_payload =
        nlohmann::json::parse(decode_payload(hello));
    const std::shared_ptr<const dqvn::crypto::KeyPair> node_pubkey(
        dqvn::crypto::KeyPair::load_public_key_pem(
            hello_payload.at("publicKey").get<std::string>())
            .release());

    const std::shared_ptr<Ed25519KeyPair> kp = test_keypair();
    client.send_line(make_hello_frame("clientHello_v1", kp));
    CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

    dqvn::ComponentState client_state(kTestClientId);
    client_state.set_keypair(kp);
    auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
    sub->callsigns = {"K1ABC"};
    sub->after = 0;
    dqvn::Message req(std::move(sub), client_state, node_id);
    client.send_all(req.serialize());

    const nlohmann::json resp_header =
        nlohmann::json::parse(client.recv_line());
    CPPUNIT_ASSERT_EQUAL(std::string("subscribeResp_v1"),
                         resp_header.at("msgType").get<std::string>());

    const std::string qsl_line = client.recv_line();
    const nlohmann::json qsl_header = nlohmann::json::parse(qsl_line);
    CPPUNIT_ASSERT_EQUAL(std::string("qsl_v1"),
                         qsl_header.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(node_id, qsl_header.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("*"),
                         qsl_header.at("dest").get<std::string>());
    const int64_t issued_at = qsl_header.at("issuedAt").get<int64_t>();
    CPPUNIT_ASSERT(std::llabs(issued_at - dqvn::now()) <= 60);

    const nlohmann::json payload =
        nlohmann::json::parse(decode_payload(qsl_line));
    CPPUNIT_ASSERT_EQUAL(int64_t(1700000000),
                         payload.at("updatedAt").get<int64_t>());
    CPPUNIT_ASSERT_EQUAL(wire_id(stored), payload.at("id").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"),
                         payload.at("qsl").at("call1").at("callsign")
                             .get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), payload.at("signedBy").size());

    const dqvn::Message msg = dqvn::Message::deserialize(qsl_line);
    CPPUNIT_ASSERT_NO_THROW(
        msg.validate_incoming(*node_pubkey, kTestClientId, 60, node_id));

    client.close();
    proc.stop(2000);
}

void
NodeQslCatchupSuite::testLiveDeliveryFromReceivedQsl()
{
    TempConfigHome home;
    const std::string config_path = write_catchup_config(home);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    TcpClient client(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    const std::string client_hello = client.recv_line();
    const nlohmann::json client_hello_header =
        nlohmann::json::parse(client_hello);
    const std::string node_id =
        client_hello_header.at("src").get<std::string>();
    const nlohmann::json client_hello_payload =
        nlohmann::json::parse(decode_payload(client_hello));
    const std::shared_ptr<const dqvn::crypto::KeyPair> node_pubkey(
        dqvn::crypto::KeyPair::load_public_key_pem(
            client_hello_payload.at("publicKey").get<std::string>())
            .release());

    const std::shared_ptr<Ed25519KeyPair> kp = test_keypair();
    client.send_line(make_hello_frame("clientHello_v1", kp));
    CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

    dqvn::ComponentState client_state(kTestClientId);
    client_state.set_keypair(kp);
    auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
    sub->callsigns = {"K1ABC"};
    sub->after = 0;
    dqvn::Message req(std::move(sub), client_state, node_id);
    client.send_all(req.serialize());
    const nlohmann::json resp_header =
        nlohmann::json::parse(client.recv_line());
    CPPUNIT_ASSERT_EQUAL(std::string("subscribeResp_v1"),
                         resp_header.at("msgType").get<std::string>());

    // A node peer connects and broadcasts one valid qsl_v1.  The node stores
    // it and delivers the merged local-envelope frame live to the subscribed
    // client.
    const std::shared_ptr<Ed25519KeyPair> peer_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    TcpClient peer(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    const std::string peer_hello = peer.recv_line_raw(3000);
    CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                         nlohmann::json::parse(peer_hello).at("msgType")
                             .get<std::string>());
    peer.send_line(make_node_hello_as("N_peersender1", peer_key));
    CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

    const dqvn::QslBody body = make_body("K1ABC", "W2DEF", "2026-04-10");
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    auto payload = std::make_unique<dqvn::QslPayload>();
    payload->id = dqvn::qsl_record_id(body).wire;
    payload->qsl = body;
    payload->raw_qsl_json = raw;
    dqvn::SignedByEntry signer;
    signer.id = "N_peersender1";
    signer.signature = sign_text(*peer_key, raw);
    signer.publicKeyFingerprint = peer_key->fingerprint_wire();
    payload->signedBy.push_back(signer);

    dqvn::ComponentState peer_state("N_peersender1");
    peer_state.set_keypair(peer_key);
    dqvn::Message broadcast(std::move(payload), peer_state);
    peer.send_all(broadcast.serialize());

    const std::string qsl_line = client.recv_line();
    const nlohmann::json qsl_header = nlohmann::json::parse(qsl_line);
    CPPUNIT_ASSERT_EQUAL(std::string("qsl_v1"),
                         qsl_header.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(node_id, qsl_header.at("src").get<std::string>());
    const int64_t issued_at = qsl_header.at("issuedAt").get<int64_t>();
    CPPUNIT_ASSERT(std::llabs(issued_at - dqvn::now()) <= 60);

    const nlohmann::json qsl_payload =
        nlohmann::json::parse(decode_payload(qsl_line));
    CPPUNIT_ASSERT_EQUAL(dqvn::qsl_record_id(body).wire,
                         qsl_payload.at("id").get<std::string>());
    CPPUNIT_ASSERT(qsl_payload.at("updatedAt").get<int64_t>() > 0);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), qsl_payload.at("signedBy").size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_peersender1"),
                         qsl_payload.at("signedBy")[0].at("id")
                             .get<std::string>());

    const dqvn::Message msg = dqvn::Message::deserialize(qsl_line);
    CPPUNIT_ASSERT_NO_THROW(
        msg.validate_incoming(*node_pubkey, kTestClientId, 60, node_id));

    client.close();
    peer.close();
    proc.stop(2000);
}
