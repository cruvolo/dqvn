// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Wire-format tests for the three Milestone 5 message payloads that carry a
// submission's fate and the node-to-node store sync: qsoSubmissionAck_v1,
// submissionsSyncReq_v1 and submissionsSyncResp_v1.
//
// The ack is the client's only signal that a submission is safely in the
// network: one per submitted frame, source routed back to the client, with an
// extensible state ("ACK"/"NACK") and status ("Success", "Refreshed",
// "Duplicate", "Revision_needed"), and the highest stored revision on a NACK.
//
// The sync pair is one-hop, node-to-node, same-shard only.  One request type
// covers the probe, compare, fetch and summary phases, and exactly one body is
// present for the syncType that names it.  The field tables are
// docs/hash-storage.md section 13.1 and 13.2; the fetch page's `records` are
// full stored entry lines with the signed core in `msg`.
//
// These suites cover what the payload layer owns: page round trips, the
// required/optional split, the structural checks of validate(), and the fact
// that the message is signed and routed like every other frame.  What the
// handlers do with a well-formed payload (comparing roots, paging a bucket,
// acking a client) belongs to the node and client tests.

#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "ComponentState.h"
#include "Message.h"
#include "ProtocolErrors.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include "test_message_common.h"

using dqvn_test::make_signed_frame;
using dqvn_test::make_test_state;

class MessageAckSyncSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageAckSyncSuite);
    CPPUNIT_TEST(testAckRoundTrip);
    CPPUNIT_TEST(testAckValidation);
    CPPUNIT_TEST(testAckWire);
    CPPUNIT_TEST(testSyncProbeRoundTrip);
    CPPUNIT_TEST(testSyncCompareRoundTrip);
    CPPUNIT_TEST(testSyncFetchRoundTrip);
    CPPUNIT_TEST(testSyncSummaryRoundTrip);
    CPPUNIT_TEST(testSyncRequiredOptionalSplit);
    CPPUNIT_TEST(testSyncRequestValidation);
    CPPUNIT_TEST(testSyncResponseValidation);
    CPPUNIT_TEST(testSyncWire);
    CPPUNIT_TEST_SUITE_END();

public:
    void testAckRoundTrip();
    void testAckValidation();
    void testAckWire();
    void testSyncProbeRoundTrip();
    void testSyncCompareRoundTrip();
    void testSyncFetchRoundTrip();
    void testSyncSummaryRoundTrip();
    void testSyncRequiredOptionalSplit();
    void testSyncRequestValidation();
    void testSyncResponseValidation();
    void testSyncWire();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageAckSyncSuite);

namespace
{

// URL-safe base64 of 32 bytes derived from `seed`, for the hash-shaped fields
// (a match hash, a root hash, a policy digest, a child value, a leaf digest).
std::string
b64_32(uint8_t seed)
{
    std::vector<uint8_t> bytes(32);
    for (std::size_t i = 0; i < bytes.size(); ++i)
        bytes[i] = static_cast<uint8_t>(seed + i);
    return dqvn::Base64::encode_urlsafe(bytes);
}

// A stored entry line's full match hash: 64 lowercase hex digits.
std::string
hex_64(uint8_t seed)
{
    return dqvn::Bytes::to_hex(std::vector<uint8_t>(32, seed));
}

const std::string&
match_hash()
{
    static const std::string value = b64_32(0x10);
    return value;
}

const std::string&
root_hash()
{
    static const std::string value = b64_32(0x40);
    return value;
}

const std::string&
another_hash()
{
    static const std::string value = b64_32(0x80);
    return value;
}

// The destination of an ack and the sender of the submissions it answers.
const std::string&
client_id()
{
    static const std::string value = "C_client1";
    return value;
}

// The msgId of the qsoSubmission_v1 frame an ack answers.  The grammar is
// "printable ASCII other than '|'", 1 to 128 characters.
const std::string&
submission_msg_id()
{
    static const std::string value = "C_client1_1764999990000_abcd1234";
    return value;
}

// The payload bytes a Message carries, parsed back to JSON, so a test can
// assert on what actually travels rather than on the in-memory fields.
nlohmann::json
sent_payload(const dqvn::Message& msg)
{
    return nlohmann::json::parse(
        dqvn::Bytes::to_string(dqvn::Base64::decode(msg.header().payload)));
}

// One well-formed stored entry line's signed core: the fields the frame
// signature covers, with the mutable relay fields absent.
nlohmann::json
signed_core()
{
    nlohmann::json msg;
    msg["msgId"] = submission_msg_id();
    msg["msgType"] = "qsoSubmission_v1";
    msg["src"] = client_id();
    msg["dest"] = "*";
    msg["issuedAt"] = 1764999990;
    msg["nonce"] = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x11));
    msg["payload"] = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(64, 0x22));
    msg["signature"] = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(96, 0x33));
    return msg;
}

dqvn::QsoSubmissionAckPayload
ack_success()
{
    dqvn::QsoSubmissionAckPayload p;
    p.inResponseTo = submission_msg_id();
    p.matchHash = match_hash();
    p.state = "ACK";
    p.status = "Success";
    p.storedAt = 1765000000;
    return p;
}

dqvn::QsoSubmissionAckPayload
ack_duplicate()
{
    dqvn::QsoSubmissionAckPayload p;
    p.inResponseTo = submission_msg_id();
    p.matchHash = match_hash();
    p.state = "NACK";
    p.status = "Duplicate";
    p.highestRevision = 2;
    p.storedAt = 1765000000;
    return p;
}

// A probe request for the unsharded (whole hash space) node.
dqvn::SubmissionsSyncReqPayload
probe_request()
{
    dqvn::SubmissionsSyncReqPayload p;
    p.shardBitmask = 0x0000;
    p.shardValue = 0x0000;
    p.syncType = "probe";
    p.rootEpoch = 184467;
    p.rootHash = root_hash();
    p.treeSizeRecords = 1000000;
    return p;
}

// A probe response with the responder's shard identity and root.
dqvn::SubmissionsSyncRespPayload
probe_response(bool in_sync)
{
    dqvn::SubmissionsSyncRespPayload p;
    p.syncType = "probe";
    p.inSync = in_sync;
    p.shardBitmask = 0x0000;
    p.shardValue = 0x0000;
    p.rootHash = root_hash();
    p.rootEpoch = 184467;
    return p;
}

// A compare request at level 4 of the unsharded tree, span 2, reporting three
// non-empty children (indexes 0..3 are the four grandchildren of that node).
dqvn::SubmissionsSyncReqPayload
compare_request()
{
    dqvn::SubmissionsSyncReqPayload p;
    p.shardBitmask = 0x0000;
    p.shardValue = 0x0000;
    p.syncType = "compare";
    p.rootEpoch = 184467;
    p.rootHash = root_hash();
    p.treeSizeRecords = 1000000;
    dqvn::SyncCompareRequest body;
    body.level = 4;
    body.pos = 2;
    body.span = 2;
    body.children = {0, 2, 3};
    p.compare = body;
    return p;
}

dqvn::SubmissionsSyncRespPayload
compare_response()
{
    dqvn::SubmissionsSyncRespPayload p;
    p.syncType = "compare";
    p.shardBitmask = 0x0000;
    p.shardValue = 0x0000;
    p.rootHash = root_hash();
    p.rootEpoch = 184467;
    std::vector<dqvn::SyncChildHash> children;
    dqvn::SyncChildHash c1;
    c1.index = 1;
    c1.hash = another_hash();
    children.push_back(c1);
    dqvn::SyncChildHash c3;
    c3.index = 3;
    c3.hash = b64_32(0x60);
    children.push_back(c3);
    p.childHashes = children;
    return p;
}

dqvn::SubmissionsSyncReqPayload
fetch_request()
{
    dqvn::SubmissionsSyncReqPayload p;
    p.shardBitmask = 0x0000;
    p.shardValue = 0x0000;
    p.syncType = "fetch";
    p.rootEpoch = 184467;
    p.treeSizeRecords = 1000000;
    dqvn::SyncFetchRequest body;
    body.bucketStart = 4096;
    body.bucketEnd = 4607;
    p.fetch = body;
    p.maxRecords = 512;
    p.maxBytes = 262144;
    return p;
}

dqvn::SyncRecord
stored_record()
{
    dqvn::SyncRecord r;
    r.hash = hex_64(0xa1);
    r.submitted = 1765000000;
    r.msg = signed_core();
    return r;
}

dqvn::SubmissionsSyncRespPayload
fetch_response()
{
    dqvn::SubmissionsSyncRespPayload p;
    p.syncType = "fetch";
    p.shardBitmask = 0x0000;
    p.shardValue = 0x0000;
    p.rootHash = root_hash();
    p.rootEpoch = 184467;
    p.records = std::vector<dqvn::SyncRecord>{stored_record()};
    p.nextCursor = "cursor-1";
    p.maxRecords = 512;
    p.maxBytes = 262144;
    return p;
}

dqvn::SubmissionsSyncReqPayload
summary_request()
{
    dqvn::SubmissionsSyncReqPayload p;
    p.shardBitmask = 0x0000;
    p.shardValue = 0x0000;
    p.syncType = "summary";
    p.rootEpoch = 184467;
    p.treeSizeRecords = 1000000;
    dqvn::SyncSummaryRequest body;
    body.bucketStart = 0;
    body.bucketEnd = 65535;
    p.summary = body;
    return p;
}

dqvn::SubmissionsSyncRespPayload
summary_response()
{
    dqvn::SubmissionsSyncRespPayload p;
    p.syncType = "summary";
    p.shardBitmask = 0x0000;
    p.shardValue = 0x0000;
    p.rootHash = root_hash();
    p.rootEpoch = 184467;
    std::vector<dqvn::SyncBucketSummary> values;
    dqvn::SyncBucketSummary s1;
    s1.bucket = 4096;
    s1.count = 3;
    s1.leafDigest = b64_32(0x20);
    values.push_back(s1);
    dqvn::SyncBucketSummary s2;
    s2.bucket = 4097;
    s2.count = 0;
    s2.leafDigest = b64_32(0x00);
    values.push_back(s2);
    p.summaries = values;
    return p;
}

} // namespace

// ---------------------------------------------------------------------------
// qsoSubmissionAck_v1
// ---------------------------------------------------------------------------

void
MessageAckSyncSuite::testAckRoundTrip()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodeack");

    // An accepted frame: state ACK, status Success, no highestRevision.
    {
        const QsoSubmissionAckPayload payload = ack_success();
        const Message msg(std::make_unique<QsoSubmissionAckPayload>(payload),
                          state,
                          client_id());

        const nlohmann::json sent = sent_payload(msg);
        CPPUNIT_ASSERT_EQUAL(std::string("ACK"), sent.at("state").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::string("Success"), sent.at("status").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::int64_t(1765000000), sent.at("storedAt").get<int64_t>());
        CPPUNIT_ASSERT_EQUAL(std::string(submission_msg_id()),
                             sent.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(match_hash(), sent.at("matchHash").get<std::string>());
        CPPUNIT_ASSERT_MESSAGE("an accepted ack must not carry highestRevision",
                               !sent.contains("highestRevision"));

        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmissionAck_v1"), parsed.header().msgType);
        const auto& ack = dynamic_cast<const QsoSubmissionAckPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(submission_msg_id(), ack.inResponseTo);
        CPPUNIT_ASSERT_EQUAL(match_hash(), ack.matchHash);
        CPPUNIT_ASSERT_EQUAL(std::string("ACK"), ack.state);
        CPPUNIT_ASSERT_EQUAL(std::string("Success"), ack.status);
        CPPUNIT_ASSERT_MESSAGE("highestRevision must be absent",
                               !ack.highestRevision.has_value());
        CPPUNIT_ASSERT_EQUAL(std::int64_t(1765000000), ack.storedAt);
        CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
        // The ack is source routed with an empty route: it has reached its
        // final recipient, the client it names.
        CPPUNIT_ASSERT_NO_THROW(
            parsed.validate_incoming(*state.keypair(), client_id(), 3600));
        CPPUNIT_ASSERT_NO_THROW(parsed.validate_outgoing(state.id(), state.keypair().get()));
    }

    // A duplicate: state NACK, status Duplicate, with the stored revision so
    // the client knows a resubmission must carry a greater one.
    {
        const QsoSubmissionAckPayload payload = ack_duplicate();
        const Message msg(std::make_unique<QsoSubmissionAckPayload>(payload),
                          state,
                          client_id());
        const nlohmann::json sent = sent_payload(msg);
        CPPUNIT_ASSERT_EQUAL(std::string("NACK"), sent.at("state").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::string("Duplicate"), sent.at("status").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(2, sent.at("highestRevision").get<int>());

        const Message parsed = Message::deserialize(msg.serialize());
        const auto& ack = dynamic_cast<const QsoSubmissionAckPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::string("NACK"), ack.state);
        CPPUNIT_ASSERT_EQUAL(std::string("Duplicate"), ack.status);
        CPPUNIT_ASSERT(ack.highestRevision.has_value());
        CPPUNIT_ASSERT_EQUAL(2, *ack.highestRevision);
        CPPUNIT_ASSERT(ack.validate().empty());
        CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
        CPPUNIT_ASSERT_NO_THROW(
            parsed.validate_incoming(*state.keypair(), client_id(), 3600));
    }

    // Refreshed and Revision_needed are NACKs carrying highestRevision too.
    for (const std::string& status : {std::string("Refreshed"),
                                      std::string("Revision_needed")}) {
        QsoSubmissionAckPayload payload = ack_duplicate();
        payload.status = status;
        const Message msg(std::make_unique<QsoSubmissionAckPayload>(payload),
                          state,
                          client_id());
        const nlohmann::json sent = sent_payload(msg);
        CPPUNIT_ASSERT_EQUAL(std::string("NACK"), sent.at("state").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(status, sent.at("status").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(2, sent.at("highestRevision").get<int>());

        const Message parsed = Message::deserialize(msg.serialize());
        const auto& ack = dynamic_cast<const QsoSubmissionAckPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(status, ack.status);
        CPPUNIT_ASSERT_EQUAL(2, *ack.highestRevision);
        CPPUNIT_ASSERT(ack.validate().empty());
    }

    // A missing optional highestRevision survives the wire as absent, and a
    // stored revision of 0 is a value, not the absence sentinel.
    {
        dqvn::QsoSubmissionAckPayload payload = ack_duplicate();
        payload.highestRevision = 0;
        const nlohmann::json j = payload.to_json();
        CPPUNIT_ASSERT(j.contains("highestRevision"));
        CPPUNIT_ASSERT_EQUAL(0, j.at("highestRevision").get<int>());
        dqvn::QsoSubmissionAckPayload parsed;
        parsed.from_json(j);
        CPPUNIT_ASSERT(parsed.highestRevision.has_value());
        CPPUNIT_ASSERT_EQUAL(0, *parsed.highestRevision);
    }
}

void
MessageAckSyncSuite::testAckValidation()
{
    using namespace dqvn;

    {
        QsoSubmissionAckPayload p = ack_success();
        CPPUNIT_ASSERT_MESSAGE(p.validate(), p.validate().empty());
    }
    {
        QsoSubmissionAckPayload p = ack_duplicate();
        CPPUNIT_ASSERT_MESSAGE(p.validate(), p.validate().empty());
    }

    // inResponseTo must be a msgId, not merely a non-empty string.
    {
        QsoSubmissionAckPayload p = ack_success();
        p.inResponseTo.clear();
        CPPUNIT_ASSERT(p.validate().find("inResponseTo") != std::string::npos);
        p.inResponseTo = "bad|id";
        CPPUNIT_ASSERT(p.validate().find("inResponseTo") != std::string::npos);
        p.inResponseTo = std::string(129, 'a');
        CPPUNIT_ASSERT(p.validate().find("inResponseTo") != std::string::npos);
    }

    // matchHash is the 32-byte match hash in base64, not an arbitrary echo.
    {
        QsoSubmissionAckPayload p = ack_success();
        p.matchHash.clear();
        CPPUNIT_ASSERT(p.validate().find("matchHash") != std::string::npos);
        p.matchHash = "not base64!!";
        CPPUNIT_ASSERT(p.validate().find("matchHash") != std::string::npos);
        p.matchHash = Base64::encode_urlsafe(std::vector<uint8_t>(31, 0x01));
        CPPUNIT_ASSERT(p.validate().find("32 bytes") != std::string::npos);
    }

    // state and status are tokens.  The values this release defines are
    // validated as a pair; an unknown token is carried so a later release can
    // add one without a wire-type change.
    {
        QsoSubmissionAckPayload p = ack_success();
        p.state.clear();
        CPPUNIT_ASSERT(p.validate().find("state") != std::string::npos);
        p.state = "ACK!";
        CPPUNIT_ASSERT(p.validate().find("state") != std::string::npos);
        p.state = "Pending";
        CPPUNIT_ASSERT_MESSAGE(p.validate(), p.validate().empty());

        p.status.clear();
        CPPUNIT_ASSERT(p.validate().find("status") != std::string::npos);
        p.status = "Success";
        p.state = "NACK";
        p.status = "RateLimited";
        CPPUNIT_ASSERT_MESSAGE(p.validate(), p.validate().empty());
    }

    // The defined ACK/NACK pairs cannot be mixed.
    for (const std::string& status : {std::string("Refreshed"),
                                      std::string("Duplicate"),
                                      std::string("Revision_needed")}) {
        QsoSubmissionAckPayload p = ack_success();
        p.status = status;
        CPPUNIT_ASSERT(p.validate().find(status) != std::string::npos);

        p = ack_duplicate();
        p.status = status;
        CPPUNIT_ASSERT_MESSAGE(p.validate(), p.validate().empty());
    }
    {
        QsoSubmissionAckPayload p = ack_duplicate();
        p.status = "Success";
        CPPUNIT_ASSERT(p.validate().find("NACK") != std::string::npos);
    }

    // Every NACK status must carry the stored revision, and a revision is
    // never negative.
    for (const std::string& status : {std::string("Refreshed"),
                                      std::string("Duplicate"),
                                      std::string("Revision_needed")}) {
        QsoSubmissionAckPayload p = ack_duplicate();
        p.status = status;
        p.highestRevision.reset();
        CPPUNIT_ASSERT(p.validate().find("highestRevision") != std::string::npos);
        p.highestRevision = -1;
        CPPUNIT_ASSERT(p.validate().find("negative") != std::string::npos);
    }

    // highestRevision is bounded to the shared protocol maximum (INT_MAX - 1)
    // so that highestRevision + 1 cannot overflow; INT_MAX is rejected.
    {
        QsoSubmissionAckPayload p = ack_duplicate();
        p.highestRevision = std::numeric_limits<int>::max() - 1;
        CPPUNIT_ASSERT_MESSAGE(p.validate(), p.validate().empty());
        p.highestRevision = std::numeric_limits<int>::max();
        const std::string reason = p.validate();
        CPPUNIT_ASSERT_MESSAGE("INT_MAX highestRevision was accepted",
                               reason.find("highestRevision") != std::string::npos);
        CPPUNIT_ASSERT(reason.find("maximum") != std::string::npos);
    }

    // storedAt is the node's commit time: required and positive.
    {
        QsoSubmissionAckPayload p = ack_success();
        p.storedAt = 0;
        CPPUNIT_ASSERT(p.validate().find("storedAt") != std::string::npos);
        p.storedAt = -1;
        CPPUNIT_ASSERT(p.validate().find("storedAt") != std::string::npos);
    }
}

void
MessageAckSyncSuite::testAckWire()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodeackwire");

    // A well-formed ack frame is accepted.
    const std::string good =
        R"({"inResponseTo":")" + submission_msg_id() + R"(",)"
        R"("matchHash":")" + match_hash() + R"(",)"
        R"("state":"ACK","status":"Success","storedAt":1765000000})";
    {
        const Message parsed = Message::deserialize(
            make_signed_frame(state, "ack-good", "qsoSubmissionAck_v1", good, client_id()));
        CPPUNIT_ASSERT_NO_THROW(parsed.validate_without_signature(client_id(), 3600));
    }

    // A field the payload type requires and the frame omits is a payload
    // error, not an empty default.
    {
        const std::string missing =
            R"({"matchHash":")" + match_hash() + R"(",)"
            R"("state":"ACK","status":"Success","storedAt":1765000000})";
        try {
            Message::deserialize(
                make_signed_frame(state, "ack-missing", "qsoSubmissionAck_v1",
                                  missing, client_id()));
            CPPUNIT_FAIL("an ack without inResponseTo was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_PAYLOAD_JSON, e.error());
            CPPUNIT_ASSERT(std::string(e.what()).find("inResponseTo") != std::string::npos);
        }
        try {
            Message::deserialize(
                make_signed_frame(state, "ack-missing-store", "qsoSubmissionAck_v1",
                                  R"({"inResponseTo":")" + submission_msg_id()
                                  + R"(","matchHash":")" + match_hash()
                                  + R"(","state":"ACK","status":"Success"})",
                                  client_id()));
            CPPUNIT_FAIL("an ack without storedAt was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_PAYLOAD_JSON, e.error());
            CPPUNIT_ASSERT(std::string(e.what()).find("storedAt") != std::string::npos);
        }
    }

    // A field of the wrong type is ERR_BAD_FIELD, and a numeric field is
    // range checked rather than truncated.
    {
        try {
            Message::deserialize(make_signed_frame(
                state,
                "ack-bad-type",
                "qsoSubmissionAck_v1",
                R"({"inResponseTo":")" + submission_msg_id()
                    + R"(","matchHash":42,"state":"ACK","status":"Success","storedAt":1})",
                client_id()));
            CPPUNIT_FAIL("an ack with a numeric matchHash was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
        }
        try {
            Message::deserialize(make_signed_frame(
                state,
                "ack-bad-revision",
                "qsoSubmissionAck_v1",
                R"({"inResponseTo":")" + submission_msg_id()
                    + R"(","matchHash":")" + match_hash()
                    + R"(","state":"NACK","status":"Duplicate","highestRevision":1.5,)"
                      R"("storedAt":1})",
                client_id()));
            CPPUNIT_FAIL("an ack with a fractional highestRevision was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
        }
    }

    // A field that is present but semantically wrong passes from_json() and is
    // refused by validate(), which is ERR_PAYLOAD_INVALID at the message layer.
    {
        const std::string contradictory =
            R"({"inResponseTo":")" + submission_msg_id()
            + R"(","matchHash":")" + match_hash()
            + R"(","state":"ACK","status":"Duplicate","storedAt":1765000000})";
        const Message parsed = Message::deserialize(
            make_signed_frame(state, "ack-contradictory", "qsoSubmissionAck_v1",
                              contradictory, client_id()));
        try {
            parsed.validate_without_signature(client_id(), 3600);
            CPPUNIT_FAIL("an ACK with status Duplicate was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_PAYLOAD_INVALID, e.error());
            CPPUNIT_ASSERT_EQUAL(108, e.error_num());
        }

        // highestRevision above the protocol maximum is the same payload error.
        const std::string overlong_revision =
            R"({"inResponseTo":")" + submission_msg_id()
            + R"(","matchHash":")" + match_hash()
            + R"(","state":"NACK","status":"Duplicate","highestRevision":)"
            + std::to_string(std::numeric_limits<int>::max())
            + R"(,"storedAt":1765000000})";
        const Message over_parsed = Message::deserialize(
            make_signed_frame(state, "ack-overlong-revision", "qsoSubmissionAck_v1",
                              overlong_revision, client_id()));
        try {
            over_parsed.validate_without_signature(client_id(), 3600);
            CPPUNIT_FAIL("an ack with highestRevision INT_MAX was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_PAYLOAD_INVALID, e.error());
            CPPUNIT_ASSERT(std::string(e.what()).find("highestRevision")
                           != std::string::npos);
        }
    }
}

// ---------------------------------------------------------------------------
// submissionsSyncReq_v1 / submissionsSyncResp_v1: round trips
// ---------------------------------------------------------------------------

void
MessageAckSyncSuite::testSyncProbeRoundTrip()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodesyncprobe");

    {
        SubmissionsSyncReqPayload payload = probe_request();
        const Message msg(
            std::make_unique<SubmissionsSyncReqPayload>(payload), state,
            dqvn_test::test_receiver_id());
        const nlohmann::json sent = sent_payload(msg);
        CPPUNIT_ASSERT_EQUAL(std::string("probe"), sent.at("syncType").get<std::string>());
        // The shard root's depth is popcount(shardBitmask), so it is not
        // carried: the mask states it.
        CPPUNIT_ASSERT(!sent.contains("rootDepth"));
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(184467), sent.at("rootEpoch").get<uint64_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1000000), sent.at("treeSizeRecords").get<uint64_t>());
        CPPUNIT_ASSERT_EQUAL(root_hash(), sent.at("rootHash").get<std::string>());
        // No body and no M8/M14 policy fields in an M5 probe.
        CPPUNIT_ASSERT(!sent.contains("compare"));
        CPPUNIT_ASSERT(!sent.contains("fetch"));
        CPPUNIT_ASSERT(!sent.contains("summary"));
        CPPUNIT_ASSERT(!sent.contains("cutoff"));
        CPPUNIT_ASSERT(!sent.contains("policyDigest"));

        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncReq_v1"), parsed.header().msgType);
        const auto& req = dynamic_cast<const SubmissionsSyncReqPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(uint16_t(0x0000), req.shardBitmask);
        CPPUNIT_ASSERT_EQUAL(std::string("probe"), req.syncType);
        CPPUNIT_ASSERT_EQUAL(uint64_t(184467), req.rootEpoch);
        CPPUNIT_ASSERT_EQUAL(root_hash(), req.rootHash);
        CPPUNIT_ASSERT_EQUAL(uint64_t(1000000), req.treeSizeRecords);
        CPPUNIT_ASSERT(!req.compare.has_value());
        CPPUNIT_ASSERT(!req.fetch.has_value());
        CPPUNIT_ASSERT(!req.summary.has_value());
        CPPUNIT_ASSERT(req.validate().empty());
        CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
        CPPUNIT_ASSERT_NO_THROW(
            parsed.validate_incoming(*state.keypair(), dqvn_test::test_receiver_id(), 3600));
    }

    for (const bool in_sync : {true, false}) {
        SubmissionsSyncRespPayload payload = probe_response(in_sync);
        const Message msg(
            std::make_unique<SubmissionsSyncRespPayload>(payload), state,
            dqvn_test::test_receiver_id());
        const nlohmann::json sent = sent_payload(msg);
        CPPUNIT_ASSERT_EQUAL(std::string("probe"), sent.at("syncType").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(in_sync, sent.at("inSync").get<bool>());
        CPPUNIT_ASSERT_EQUAL(root_hash(), sent.at("rootHash").get<std::string>());
        // The responder names its shard with the mask; its root depth is the
        // mask's popcount and is not a field.
        CPPUNIT_ASSERT(!sent.contains("rootDepth"));
        CPPUNIT_ASSERT(!sent.contains("records"));
        CPPUNIT_ASSERT(!sent.contains("childHashes"));
        CPPUNIT_ASSERT(!sent.contains("summaries"));

        const Message parsed = Message::deserialize(msg.serialize());
        const auto& resp = dynamic_cast<const SubmissionsSyncRespPayload&>(parsed.payload());
        CPPUNIT_ASSERT(resp.inSync.has_value());
        CPPUNIT_ASSERT_EQUAL(in_sync, *resp.inSync);
        CPPUNIT_ASSERT_EQUAL(root_hash(), resp.rootHash);
        CPPUNIT_ASSERT(!resp.records.has_value());
        CPPUNIT_ASSERT(resp.validate().empty());
        CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
        CPPUNIT_ASSERT_NO_THROW(
            parsed.validate_incoming(*state.keypair(), dqvn_test::test_receiver_id(), 3600));
    }
}

void
MessageAckSyncSuite::testSyncCompareRoundTrip()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodesynccompare");

    {
        const SubmissionsSyncReqPayload payload = compare_request();
        const Message msg(
            std::make_unique<SubmissionsSyncReqPayload>(payload), state,
            dqvn_test::test_receiver_id());
        const nlohmann::json sent = sent_payload(msg);
        const nlohmann::json& compare = sent.at("compare");
        CPPUNIT_ASSERT_EQUAL(4, compare.at("level").get<int>());
        CPPUNIT_ASSERT_EQUAL(2, compare.at("pos").get<int>());
        CPPUNIT_ASSERT_EQUAL(2, compare.at("span").get<int>());
        CPPUNIT_ASSERT_EQUAL(std::size_t(3), compare.at("children").size());
        CPPUNIT_ASSERT_EQUAL(0, compare.at("children").at(0).get<int>());
        CPPUNIT_ASSERT_EQUAL(3, compare.at("children").at(2).get<int>());
        CPPUNIT_ASSERT(!sent.contains("fetch"));
        CPPUNIT_ASSERT(!sent.contains("summary"));

        const Message parsed = Message::deserialize(msg.serialize());
        const auto& req = dynamic_cast<const SubmissionsSyncReqPayload&>(parsed.payload());
        CPPUNIT_ASSERT(req.compare.has_value());
        CPPUNIT_ASSERT_EQUAL(uint16_t(4), req.compare->level);
        CPPUNIT_ASSERT_EQUAL(uint32_t(2), req.compare->pos);
        CPPUNIT_ASSERT_EQUAL(uint16_t(2), req.compare->span);
        CPPUNIT_ASSERT(req.compare->children == std::vector<uint16_t>({0, 2, 3}));
        CPPUNIT_ASSERT(req.validate().empty());
        CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
    }

    {
        const SubmissionsSyncRespPayload payload = compare_response();
        const Message msg(
            std::make_unique<SubmissionsSyncRespPayload>(payload), state,
            dqvn_test::test_receiver_id());
        const nlohmann::json sent = sent_payload(msg);
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), sent.at("childHashes").size());
        CPPUNIT_ASSERT_EQUAL(1, sent.at("childHashes").at(0).at("index").get<int>());
        CPPUNIT_ASSERT_EQUAL(another_hash(),
                             sent.at("childHashes").at(0).at("hash").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(3, sent.at("childHashes").at(1).at("index").get<int>());
        CPPUNIT_ASSERT(!sent.contains("inSync"));
        CPPUNIT_ASSERT(!sent.contains("records"));
        CPPUNIT_ASSERT(!sent.contains("summaries"));

        const Message parsed = Message::deserialize(msg.serialize());
        const auto& resp = dynamic_cast<const SubmissionsSyncRespPayload&>(parsed.payload());
        CPPUNIT_ASSERT(resp.childHashes.has_value());
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), resp.childHashes->size());
        CPPUNIT_ASSERT_EQUAL(uint16_t(1), (*resp.childHashes)[0].index);
        CPPUNIT_ASSERT_EQUAL(another_hash(), (*resp.childHashes)[0].hash);
        CPPUNIT_ASSERT(resp.validate().empty());
        CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
        CPPUNIT_ASSERT_NO_THROW(
            parsed.validate_incoming(*state.keypair(), dqvn_test::test_receiver_id(), 3600));
    }
}

void
MessageAckSyncSuite::testSyncFetchRoundTrip()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodesyncfetch");

    // First fetch request of a range: no cursor in the JSON, a nullopt here.
    {
        const SubmissionsSyncReqPayload payload = fetch_request();
        const Message msg(
            std::make_unique<SubmissionsSyncReqPayload>(payload), state,
            dqvn_test::test_receiver_id());
        const nlohmann::json sent = sent_payload(msg);
        const nlohmann::json& body = sent.at("fetch");
        CPPUNIT_ASSERT_EQUAL(4096, body.at("bucketStart").get<int>());
        CPPUNIT_ASSERT_EQUAL(4607, body.at("bucketEnd").get<int>());
        CPPUNIT_ASSERT_MESSAGE("the first request of a range has no cursor",
                               !body.contains("cursor"));
        CPPUNIT_ASSERT(!sent.contains("rootHash"));
        CPPUNIT_ASSERT_EQUAL(512u, sent.at("maxRecords").get<unsigned>());
        CPPUNIT_ASSERT_EQUAL(262144u, sent.at("maxBytes").get<unsigned>());

        const Message parsed = Message::deserialize(msg.serialize());
        const auto& req = dynamic_cast<const SubmissionsSyncReqPayload&>(parsed.payload());
        CPPUNIT_ASSERT(req.fetch.has_value());
        CPPUNIT_ASSERT_EQUAL(uint16_t(4096), req.fetch->bucketStart);
        CPPUNIT_ASSERT_EQUAL(uint16_t(4607), req.fetch->bucketEnd);
        CPPUNIT_ASSERT(req.fetch->cursor.empty());
        CPPUNIT_ASSERT(!req.rootHash.empty() == false);
        CPPUNIT_ASSERT(req.maxRecords.has_value());
        CPPUNIT_ASSERT_EQUAL(uint32_t(512), *req.maxRecords);
        CPPUNIT_ASSERT(req.validate().empty());
        CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
    }

    // A continuation carries the opaque cursor back.
    {
        SubmissionsSyncReqPayload payload = fetch_request();
        payload.fetch->cursor = "cursor-1";
        const Message msg(
            std::make_unique<SubmissionsSyncReqPayload>(payload), state,
            dqvn_test::test_receiver_id());
        CPPUNIT_ASSERT_EQUAL(std::string("cursor-1"),
                             sent_payload(msg).at("fetch").at("cursor").get<std::string>());
        const Message parsed = Message::deserialize(msg.serialize());
        const auto& req = dynamic_cast<const SubmissionsSyncReqPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::string("cursor-1"), req.fetch->cursor);
        CPPUNIT_ASSERT(req.validate().empty());
    }

    // The fetch page: full entry lines, a continuation, and the applied budgets.
    {
        const SubmissionsSyncRespPayload payload = fetch_response();
        const Message msg(
            std::make_unique<SubmissionsSyncRespPayload>(payload), state,
            dqvn_test::test_receiver_id());
        const nlohmann::json sent = sent_payload(msg);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), sent.at("records").size());
        const nlohmann::json& record = sent.at("records").at(0);
        CPPUNIT_ASSERT_EQUAL(hex_64(0xa1), record.at("hash").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1765000000), record.at("submitted").get<uint64_t>());
        // The signed core travels verbatim, without the mutable relay fields.
        const nlohmann::json core = record.at("msg");
        CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmission_v1"),
                             core.at("msgType").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::string(submission_msg_id()),
                             core.at("msgId").get<std::string>());
        CPPUNIT_ASSERT(!core.contains("ttl"));
        CPPUNIT_ASSERT(!core.contains("seenBy"));
        CPPUNIT_ASSERT(!core.contains("sourceRoute"));
        CPPUNIT_ASSERT_EQUAL(std::string("cursor-1"),
                             sent.at("nextCursor").get<std::string>());
        CPPUNIT_ASSERT(!sent.contains("inSync"));

        const Message parsed = Message::deserialize(msg.serialize());
        const auto& resp = dynamic_cast<const SubmissionsSyncRespPayload&>(parsed.payload());
        CPPUNIT_ASSERT(resp.records.has_value());
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), resp.records->size());
        CPPUNIT_ASSERT_EQUAL(hex_64(0xa1), (*resp.records)[0].hash);
        CPPUNIT_ASSERT_EQUAL(uint64_t(1765000000), (*resp.records)[0].submitted);
        CPPUNIT_ASSERT_EQUAL(signed_core(), (*resp.records)[0].msg);
        CPPUNIT_ASSERT_EQUAL(std::string("cursor-1"), resp.nextCursor);
        CPPUNIT_ASSERT(resp.maxRecords.has_value());
        CPPUNIT_ASSERT_EQUAL(uint32_t(512), *resp.maxRecords);
        CPPUNIT_ASSERT(resp.validate().empty());
        CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
        CPPUNIT_ASSERT_NO_THROW(
            parsed.validate_incoming(*state.keypair(), dqvn_test::test_receiver_id(), 3600));
    }

    // An empty page with a cursor means "continue"; an empty page without one
    // means the range was genuinely empty.  Both are present-and-empty, not
    // absent.
    {
        SubmissionsSyncRespPayload payload = fetch_response();
        payload.records = std::vector<SyncRecord>{};
        payload.nextCursor = "cursor-2";
        const nlohmann::json sent = payload.to_json();
        CPPUNIT_ASSERT(sent.contains("records"));
        CPPUNIT_ASSERT(sent.at("records").is_array());
        CPPUNIT_ASSERT_EQUAL(std::size_t(0), sent.at("records").size());
        CPPUNIT_ASSERT(sent.contains("nextCursor"));
        CPPUNIT_ASSERT(payload.validate().empty());

        payload.nextCursor.clear();
        const nlohmann::json empty = payload.to_json();
        CPPUNIT_ASSERT(empty.contains("records"));
        CPPUNIT_ASSERT(!empty.contains("nextCursor"));
        CPPUNIT_ASSERT(payload.validate().empty());
    }
}

void
MessageAckSyncSuite::testSyncSummaryRoundTrip()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodesyncsummary");

    {
        const SubmissionsSyncReqPayload payload = summary_request();
        const Message msg(
            std::make_unique<SubmissionsSyncReqPayload>(payload), state,
            dqvn_test::test_receiver_id());
        const nlohmann::json sent = sent_payload(msg);
        CPPUNIT_ASSERT_EQUAL(0, sent.at("summary").at("bucketStart").get<int>());
        CPPUNIT_ASSERT_EQUAL(65535, sent.at("summary").at("bucketEnd").get<int>());
        CPPUNIT_ASSERT(!sent.contains("compare"));
        CPPUNIT_ASSERT(!sent.contains("fetch"));

        const Message parsed = Message::deserialize(msg.serialize());
        const auto& req = dynamic_cast<const SubmissionsSyncReqPayload&>(parsed.payload());
        CPPUNIT_ASSERT(req.summary.has_value());
        CPPUNIT_ASSERT_EQUAL(uint16_t(0), req.summary->bucketStart);
        CPPUNIT_ASSERT_EQUAL(uint16_t(65535), req.summary->bucketEnd);
        CPPUNIT_ASSERT(req.validate().empty());
    }

    {
        const SubmissionsSyncRespPayload payload = summary_response();
        const Message msg(
            std::make_unique<SubmissionsSyncRespPayload>(payload), state,
            dqvn_test::test_receiver_id());
        const nlohmann::json sent = sent_payload(msg);
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), sent.at("summaries").size());
        CPPUNIT_ASSERT_EQUAL(4096, sent.at("summaries").at(0).at("bucket").get<int>());
        CPPUNIT_ASSERT_EQUAL(3, sent.at("summaries").at(0).at("count").get<int>());
        CPPUNIT_ASSERT_EQUAL(b64_32(0x20),
                             sent.at("summaries").at(0).at("leafDigest").get<std::string>());
        CPPUNIT_ASSERT(!sent.contains("records"));
        CPPUNIT_ASSERT(!sent.contains("childHashes"));

        const Message parsed = Message::deserialize(msg.serialize());
        const auto& resp = dynamic_cast<const SubmissionsSyncRespPayload&>(parsed.payload());
        CPPUNIT_ASSERT(resp.summaries.has_value());
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), resp.summaries->size());
        CPPUNIT_ASSERT_EQUAL(uint16_t(4096), (*resp.summaries)[0].bucket);
        CPPUNIT_ASSERT_EQUAL(uint64_t(3), (*resp.summaries)[0].count);
        CPPUNIT_ASSERT_EQUAL(b64_32(0x20), (*resp.summaries)[0].leafDigest);
        CPPUNIT_ASSERT(resp.validate().empty());
        CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
        CPPUNIT_ASSERT_NO_THROW(
            parsed.validate_incoming(*state.keypair(), dqvn_test::test_receiver_id(), 3600));
    }
}

// ---------------------------------------------------------------------------
// Required / optional split and presence
// ---------------------------------------------------------------------------

void
MessageAckSyncSuite::testSyncRequiredOptionalSplit()
{
    using namespace dqvn;

    // The required fields are always emitted, the optional ones only when they
    // carry a value, and a message that omits them parses to the same absence.
    {
        const SubmissionsSyncReqPayload p = probe_request();
        const nlohmann::json j = p.to_json();
        for (const char* key : {"shardBitmask", "shardValue", "syncType",
                                "rootEpoch", "rootHash", "treeSizeRecords"}) {
            CPPUNIT_ASSERT_MESSAGE(std::string("probe request omits ") + key,
                                   j.contains(key));
        }
        for (const char* key : {"cutoff", "policyDigest", "compare", "fetch", "summary",
                                "maxRecords", "maxBytes"}) {
            CPPUNIT_ASSERT_MESSAGE(std::string("probe request carries ") + key,
                                   !j.contains(key));
        }

        SubmissionsSyncReqPayload parsed;
        parsed.from_json(j);
        CPPUNIT_ASSERT(!parsed.cutoff.has_value());
        CPPUNIT_ASSERT(!parsed.maxRecords.has_value());
        CPPUNIT_ASSERT(!parsed.maxBytes.has_value());
        CPPUNIT_ASSERT(parsed.policyDigest.empty());
        CPPUNIT_ASSERT(parsed.validate().empty());
    }

    // The M8/M14 policy fields are optional and travel when set.
    {
        SubmissionsSyncReqPayload p = probe_request();
        p.cutoff = 1764800000;
        p.policyDigest = b64_32(0x30);
        const nlohmann::json j = p.to_json();
        CPPUNIT_ASSERT(j.contains("cutoff"));
        CPPUNIT_ASSERT_EQUAL(std::int64_t(1764800000), j.at("cutoff").get<int64_t>());
        CPPUNIT_ASSERT_EQUAL(b64_32(0x30), j.at("policyDigest").get<std::string>());
        SubmissionsSyncReqPayload parsed;
        parsed.from_json(j);
        CPPUNIT_ASSERT(parsed.cutoff.has_value());
        CPPUNIT_ASSERT_EQUAL(std::int64_t(1764800000), *parsed.cutoff);
        CPPUNIT_ASSERT_EQUAL(b64_32(0x30), parsed.policyDigest);
        CPPUNIT_ASSERT(parsed.validate().empty());
    }

    // Each syncType requires exactly its own body.  A missing body is refused
    // rather than treated as an empty one.
    {
        SubmissionsSyncReqPayload p = probe_request();
        p.syncType = "compare";
        CPPUNIT_ASSERT(p.validate().find("compare") != std::string::npos);
        p = probe_request();
        p.syncType = "fetch";
        CPPUNIT_ASSERT(p.validate().find("fetch") != std::string::npos);
        p = probe_request();
        p.syncType = "summary";
        CPPUNIT_ASSERT(p.validate().find("summary") != std::string::npos);
    }

    // A body for another syncType is refused.
    {
        SubmissionsSyncReqPayload p = probe_request();
        p.compare = SyncCompareRequest{};
        CPPUNIT_ASSERT(p.validate().find("compare") != std::string::npos);
        p = probe_request();
        p.fetch = SyncFetchRequest{};
        CPPUNIT_ASSERT(p.validate().find("fetch") != std::string::npos);
        p = probe_request();
        p.summary = SyncSummaryRequest{};
        CPPUNIT_ASSERT(p.validate().find("summary") != std::string::npos);
    }

    // rootHash is required for probe and compare, and absent for fetch and
    // summary.
    {
        SubmissionsSyncReqPayload p = probe_request();
        p.rootHash.clear();
        CPPUNIT_ASSERT(p.validate().find("rootHash") != std::string::npos);
        p = compare_request();
        p.rootHash.clear();
        CPPUNIT_ASSERT(p.validate().find("rootHash") != std::string::npos);
        p = fetch_request();
        p.rootHash = root_hash();
        CPPUNIT_ASSERT(p.validate().find("rootHash") != std::string::npos);
        p = summary_request();
        p.rootHash = root_hash();
        CPPUNIT_ASSERT(p.validate().find("rootHash") != std::string::npos);
    }

    // The response repeats the same split: inSync for probe only, and the
    // matching body for the syncType.
    {
        SubmissionsSyncRespPayload p = probe_response(true);
        p.inSync.reset();
        CPPUNIT_ASSERT(p.validate().find("inSync") != std::string::npos);

        p = fetch_response();
        p.inSync = true;
        CPPUNIT_ASSERT(p.validate().find("inSync") != std::string::npos);

        p = fetch_response();
        p.records.reset();
        CPPUNIT_ASSERT(p.validate().find("records") != std::string::npos);
        p = compare_response();
        p.records = std::vector<SyncRecord>{};
        CPPUNIT_ASSERT(p.validate().find("records") != std::string::npos);
        p = summary_response();
        p.childHashes = std::vector<SyncChildHash>{};
        CPPUNIT_ASSERT(p.validate().find("childHashes") != std::string::npos);
        p = fetch_response();
        p.summaries = std::vector<SyncBucketSummary>{};
        CPPUNIT_ASSERT(p.validate().find("summaries") != std::string::npos);
    }

    // Parsing into a reused object starts from a clean optional state: the body
    // and cursor of an earlier message do not survive into the next one.
    {
        SubmissionsSyncReqPayload req;
        req.from_json(compare_request().to_json());
        CPPUNIT_ASSERT(req.compare.has_value());
        req.from_json(probe_request().to_json());
        CPPUNIT_ASSERT(!req.compare.has_value());
        CPPUNIT_ASSERT(!req.fetch.has_value());
        CPPUNIT_ASSERT(!req.summary.has_value());

        SubmissionsSyncRespPayload resp;
        resp.from_json(fetch_response().to_json());
        CPPUNIT_ASSERT(resp.records.has_value());
        CPPUNIT_ASSERT(!resp.nextCursor.empty());
        resp.from_json(probe_response(true).to_json());
        CPPUNIT_ASSERT(!resp.records.has_value());
        CPPUNIT_ASSERT(resp.nextCursor.empty());
        CPPUNIT_ASSERT(resp.inSync.has_value());
    }
}

// ---------------------------------------------------------------------------
// Request and response validation
// ---------------------------------------------------------------------------

void
MessageAckSyncSuite::testSyncRequestValidation()
{
    using namespace dqvn;

    {
        SubmissionsSyncReqPayload p = probe_request();
        p.syncType = "extension";
        CPPUNIT_ASSERT(p.validate().find("syncType") != std::string::npos);
    }

    // The shard pair of the discovery messages applies here unchanged: the mask
    // must be contiguous high bits and the value inside it.  The depth of the
    // shard root follows from the mask and is not a field of its own.
    {
        SubmissionsSyncReqPayload p = probe_request();
        p.shardBitmask = 0xC000;
        p.shardValue = 0x4000;
        CPPUNIT_ASSERT_MESSAGE(p.validate(), p.validate().empty());

        p.shardValue = 0x2000;   // outside the 0xC000 mask
        CPPUNIT_ASSERT(p.validate().find("shardValue") != std::string::npos);

        p = probe_request();
        p.shardBitmask = 0x2000;
        p.shardValue = 0x2000;
        CPPUNIT_ASSERT(p.validate().find("shardBitmask") != std::string::npos);
    }

    // rootHash is a 32-byte value, not any string.
    {
        SubmissionsSyncReqPayload p = probe_request();
        p.rootHash = "nope!!";
        CPPUNIT_ASSERT(p.validate().find("rootHash") != std::string::npos);
        p.rootHash = Base64::encode_urlsafe(std::vector<uint8_t>(31, 0x00));
        CPPUNIT_ASSERT(p.validate().find("32 bytes") != std::string::npos);
    }

    // The compare body: level within the shard's levels, span capped at six and
    // by the levels left below `level`, and child indexes ascending and inside
    // the span.
    {
        SubmissionsSyncReqPayload p = compare_request();
        p.compare->level = 16;
        p.compare->span = 1;
        CPPUNIT_ASSERT(p.validate().find("span") != std::string::npos);

        p = compare_request();
        p.compare->level = 12;
        p.compare->pos = 0;
        p.compare->span = 5;   // 16 - 12 = 4
        CPPUNIT_ASSERT(p.validate().find("span") != std::string::npos);

        p = compare_request();
        p.compare->span = 7;
        CPPUNIT_ASSERT(p.validate().find("span") != std::string::npos);

        p = compare_request();
        p.compare->level = 3;   // an empty mask is depth 0 here
        p.compare->pos = 0;
        p.compare->span = 3;
        p.compare->children = {0, 1, 2};
        CPPUNIT_ASSERT_MESSAGE(p.validate(), p.validate().empty());

        // The node position is within the level and within the shard.
        p = compare_request();
        p.compare->pos = 16;   // level 4 has positions 0..15
        CPPUNIT_ASSERT(p.validate().find("pos") != std::string::npos);

        p = compare_request();
        p.shardBitmask = 0xF000;
        p.shardValue = 0x4000;
        p.compare->level = 8;
        p.compare->pos = 0x4000 >> 8;
        CPPUNIT_ASSERT_MESSAGE(p.validate(), p.validate().empty());
        p.compare->pos = 0x5000 >> 8;   // in another shard
        CPPUNIT_ASSERT(p.validate().find("shard") != std::string::npos);

        p = compare_request();
        p.compare->children = {0, 2, 4};   // index 4 is outside span 2
        CPPUNIT_ASSERT(p.validate().find("outside") != std::string::npos);

        p = compare_request();
        p.compare->children = {2, 1};   // not ascending
        CPPUNIT_ASSERT(p.validate().find("ascending") != std::string::npos);

        p = compare_request();
        p.compare->children = {1, 1};   // a repeat is not ascending
        CPPUNIT_ASSERT(p.validate().find("ascending") != std::string::npos);
    }

    // A sharded requester's compare level starts at its own root depth, which is
    // the popcount of its mask: 0xF000 is depth 4, so level 3 is above its root.
    {
        SubmissionsSyncReqPayload p = compare_request();
        p.shardBitmask = 0xF000;
        p.shardValue = 0x4000;
        p.compare->level = 3;
        CPPUNIT_ASSERT(p.validate().find("level") != std::string::npos);
        p.compare->level = 4;
        CPPUNIT_ASSERT(p.validate().find("pos") != std::string::npos);
        p.compare->pos = 4;
        CPPUNIT_ASSERT_MESSAGE(p.validate(), p.validate().empty());
    }

    // Ranges are inclusive and ordered.
    {
        SubmissionsSyncReqPayload p = fetch_request();
        p.fetch->bucketStart = 4608;
        p.fetch->bucketEnd = 4607;
        CPPUNIT_ASSERT(p.validate().find("bucketStart") != std::string::npos);

        p = summary_request();
        p.summary->bucketStart = 1;
        p.summary->bucketEnd = 0;
        CPPUNIT_ASSERT(p.validate().find("bucketStart") != std::string::npos);
    }

    // Budgets, cutoff and policy digest are optional but checked when present.
    {
        SubmissionsSyncReqPayload p = probe_request();
        p.maxRecords = 0;
        CPPUNIT_ASSERT(p.validate().find("maxRecords") != std::string::npos);
        p.maxRecords.reset();
        p.maxBytes = 0;
        CPPUNIT_ASSERT(p.validate().find("maxBytes") != std::string::npos);
        p.maxBytes.reset();
        p.cutoff = -1;
        CPPUNIT_ASSERT(p.validate().find("cutoff") != std::string::npos);
        p.cutoff.reset();
        p.policyDigest = "short";
        CPPUNIT_ASSERT(p.validate().find("policyDigest") != std::string::npos);
    }
}

void
MessageAckSyncSuite::testSyncResponseValidation()
{
    using namespace dqvn;

    {
        SubmissionsSyncRespPayload p = probe_response(true);
        CPPUNIT_ASSERT_MESSAGE(p.validate(), p.validate().empty());
        p.rootHash.clear();
        CPPUNIT_ASSERT(p.validate().find("rootHash") != std::string::npos);
        // The responder's shard pair is checked the same way as the request's,
        // so a mask that is not a shard of the tree is refused.
        p = probe_response(true);
        p.shardBitmask = 0x2000;
        p.shardValue = 0x2000;
        CPPUNIT_ASSERT(p.validate().find("shardBitmask") != std::string::npos);
    }

    // A record's hash is 64 hex digits and its msg is the signed core.
    {
        SubmissionsSyncRespPayload p = fetch_response();
        p.records->at(0).hash = "a12f";
        CPPUNIT_ASSERT(p.validate().find("64 hexadecimal") != std::string::npos);

        p = fetch_response();
        p.records->at(0).msg = "not an object";
        CPPUNIT_ASSERT(p.validate().find("JSON object") != std::string::npos);

        p = fetch_response();
        p.records->at(0).msg.erase("signature");
        CPPUNIT_ASSERT(p.validate().find("signature") != std::string::npos);

        p = fetch_response();
        p.records->at(0).msg["issuedAt"] = "yesterday";
        CPPUNIT_ASSERT(p.validate().find("issuedAt") != std::string::npos);

        p = fetch_response();
        p.records->at(0).msg["ttl"] = 30;
        CPPUNIT_ASSERT(p.validate().find("ttl") != std::string::npos);

        p = fetch_response();
        p.records->at(0).msg["seenBy"] = nlohmann::json::array({"C_client1"});
        CPPUNIT_ASSERT(p.validate().find("seenBy") != std::string::npos);

        p = fetch_response();
        p.records->at(0).msg["sourceRoute"] = nlohmann::json::array();
        CPPUNIT_ASSERT(p.validate().find("sourceRoute") != std::string::npos);
    }

    // An entry line's msg may carry expiresAt when the frame did.
    {
        SubmissionsSyncRespPayload p = fetch_response();
        p.records->at(0).msg["expiresAt"] = 1765000000;
        CPPUNIT_ASSERT_MESSAGE(p.validate(), p.validate().empty());
    }

    // childHashes are ascending, each a 32-byte value.
    {
        SubmissionsSyncRespPayload p = compare_response();
        std::swap((*p.childHashes)[0].index, (*p.childHashes)[1].index);
        CPPUNIT_ASSERT(p.validate().find("ascending") != std::string::npos);

        p = compare_response();
        (*p.childHashes)[0].hash = "short";
        CPPUNIT_ASSERT(p.validate().find("childHashes hash") != std::string::npos);
    }

    // summaries are ascending, each leaf digest 32 bytes.
    {
        SubmissionsSyncRespPayload p = summary_response();
        std::swap((*p.summaries)[0].bucket, (*p.summaries)[1].bucket);
        CPPUNIT_ASSERT(p.validate().find("ascending") != std::string::npos);

        p = summary_response();
        (*p.summaries)[0].leafDigest.clear();
        CPPUNIT_ASSERT(p.validate().find("leafDigest") != std::string::npos);
    }

    // nextCursor belongs to fetch alone.
    {
        SubmissionsSyncRespPayload p = compare_response();
        p.nextCursor = "cursor-1";
        CPPUNIT_ASSERT(p.validate().find("nextCursor") != std::string::npos);
    }

    // Budgets and the policy fields are optional, checked when present.
    {
        SubmissionsSyncRespPayload p = probe_response(true);
        p.maxRecords = 0;
        CPPUNIT_ASSERT(p.validate().find("maxRecords") != std::string::npos);
        p.maxRecords.reset();
        p.maxBytes = 0;
        CPPUNIT_ASSERT(p.validate().find("maxBytes") != std::string::npos);
        p.maxBytes.reset();
        p.cutoff = -5;
        CPPUNIT_ASSERT(p.validate().find("cutoff") != std::string::npos);
        p.cutoff.reset();
        p.policyDigest = "!!!";
        CPPUNIT_ASSERT(p.validate().find("policyDigest") != std::string::npos);
    }
}

// ---------------------------------------------------------------------------
// On the wire
// ---------------------------------------------------------------------------

void
MessageAckSyncSuite::testSyncWire()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodesyncwire");
    const std::string receiver = dqvn_test::test_receiver_id();

    // The minimal probe request and its answer travel and validate.
    const std::string probe =
        R"({"shardBitmask":0,"shardValue":0,"syncType":"probe",)"
        R"("rootEpoch":184467,"rootHash":")" + root_hash() + R"(",)"
        R"("treeSizeRecords":1000000})";
    {
        const Message parsed = Message::deserialize(
            make_signed_frame(state, "sync-probe", "submissionsSyncReq_v1", probe));
        CPPUNIT_ASSERT_NO_THROW(parsed.validate_without_signature(receiver, 3600));
    }
    const std::string probe_resp =
        R"({"syncType":"probe","inSync":true,"shardBitmask":0,)"
        R"("shardValue":0,"rootHash":")" + root_hash() + R"(","rootEpoch":184467})";
    {
        const Message parsed = Message::deserialize(
            make_signed_frame(state, "sync-probe-resp", "submissionsSyncResp_v1",
                              probe_resp));
        CPPUNIT_ASSERT_NO_THROW(parsed.validate_without_signature(receiver, 3600));
    }

    // A required field the payload type requires and the frame omits.
    {
        const std::string missing =
            R"({"shardBitmask":0,"syncType":"probe",)"
            R"("rootEpoch":1,"rootHash":")" + root_hash() + R"(","treeSizeRecords":0})";
        try {
            Message::deserialize(
                make_signed_frame(state, "sync-missing", "submissionsSyncReq_v1", missing));
            CPPUNIT_FAIL("a sync request without shardValue was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_PAYLOAD_JSON, e.error());
            CPPUNIT_ASSERT(std::string(e.what()).find("shardValue") != std::string::npos);
        }
    }

    // A float where an integer belongs is refused rather than truncated, in a
    // scalar field and in an array element.
    {
        const std::string float_value =
            R"({"shardBitmask":0,"shardValue":1.5,"syncType":"probe",)"
            R"("rootEpoch":1,"rootHash":")" + root_hash() + R"(","treeSizeRecords":0})";
        try {
            Message::deserialize(make_signed_frame(
                state, "sync-float-value", "submissionsSyncReq_v1", float_value));
            CPPUNIT_FAIL("a fractional shardValue was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
        }

        const std::string float_child =
            R"({"shardBitmask":0,"shardValue":0,"syncType":"compare",)"
            R"("rootEpoch":1,"rootHash":")" + root_hash() + R"(","treeSizeRecords":0,)"
            R"("compare":{"level":4,"pos":0,"span":2,"children":[0,1.5]}})";
        try {
            Message::deserialize(make_signed_frame(
                state, "sync-float-child", "submissionsSyncReq_v1", float_child));
            CPPUNIT_FAIL("a fractional child index was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
        }

        // A value past the field's range is the same error.
        const std::string huge_mask =
            R"({"shardBitmask":70000,"shardValue":0,"syncType":"probe",)"
            R"("rootEpoch":1,"rootHash":")" + root_hash() + R"(","treeSizeRecords":0})";
        try {
            Message::deserialize(make_signed_frame(
                state, "sync-huge-mask", "submissionsSyncReq_v1", huge_mask));
            CPPUNIT_FAIL("an out-of-range shardBitmask was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
        }
    }

    // A body of the wrong JSON type is ERR_BAD_FIELD.
    {
        const std::string bad_body =
            R"({"shardBitmask":0,"shardValue":0,"syncType":"compare",)"
            R"("rootEpoch":1,"rootHash":")" + root_hash() + R"(","treeSizeRecords":0,)"
            R"("compare":"all of them"})";
        try {
            Message::deserialize(make_signed_frame(
                state, "sync-bad-body", "submissionsSyncReq_v1", bad_body));
            CPPUNIT_FAIL("a string compare body was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
        }
    }

    // Rules validate() owns are ERR_PAYLOAD_INVALID at the message layer: a
    // duplicate response carrying a record with the mutable relay fields is
    // refused even though every field parses.
    {
        nlohmann::json record = stored_record().to_json();
        record["msg"]["ttl"] = 30;
        nlohmann::json resp = probe_response(true).to_json();
        resp["syncType"] = "fetch";
        resp.erase("inSync");
        resp["records"] = nlohmann::json::array({record});
        const Message parsed = Message::deserialize(make_signed_frame(
            state, "sync-resp-bad-record", "submissionsSyncResp_v1", resp.dump()));
        try {
            parsed.validate_without_signature(receiver, 3600);
            CPPUNIT_FAIL("a record with a mutable relay field was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_PAYLOAD_INVALID, e.error());
            CPPUNIT_ASSERT_EQUAL(108, e.error_num());
        }
    }

    // A request whose shardBitmask is not one of the tree's shards, and a probe
    // response whose rootHash is not a hash, are both refused at validation.
    for (const auto& c : std::vector<std::pair<std::string, std::string>>({
             {"submissionsSyncReq_v1",
              R"({"shardBitmask":8192,"shardValue":0,"syncType":"probe",)"
              R"("rootEpoch":1,"rootHash":")" + root_hash() + R"(","treeSizeRecords":0})"},
             {"submissionsSyncResp_v1",
              R"({"syncType":"probe","inSync":false,"shardBitmask":0,)"
              R"("shardValue":0,"rootHash":"short","rootEpoch":1})"},
         })) {
        const Message parsed = Message::deserialize(
            make_signed_frame(state, "sync-bad-semantics", c.first, c.second));
        try {
            parsed.validate_without_signature(receiver, 3600);
            CPPUNIT_FAIL(c.first + " with an invalid payload was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_PAYLOAD_INVALID, e.error());
        }
    }
}
