// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the client QSO record model and JSON codec in
// QsoRecordStore.h/.cpp (docs/client-persistence.md, IP3): QSO record ID
// normalization/separation/known-answer vectors, the strict record codec,
// schema details, rejection of malformed records, and the derived
// held/revision-needed/pending predicates.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "ClientRecordFile.h"
#include "Qso.h"
#include "QsoRecordStore.h"

#include <cppunit/extensions/HelperMacros.h>
#include <nlohmann/json.hpp>

namespace
{
    dqvn::Qso
    base_qso()
    {
        return dqvn::Qso("K1ABC", "W2DEF", "20m", "SSB", int64_t(1796918000));
    }

    dqvn::SubmissionAck
    make_ack(const std::string& state, const std::string& status,
             std::optional<int> highest = std::nullopt)
    {
        dqvn::SubmissionAck ack;
        ack.msgId = "M_ack";
        ack.nodeId = "N_abc123";
        ack.state = state;
        ack.status = status;
        ack.highestRevision = highest;
        ack.storedAt = 1796918015;
        ack.receivedAt = 1796918016;
        return ack;
    }

    dqvn::SubmissionFrame
    make_frame(int64_t bucket_timestamp, const std::string& match_hash)
    {
        dqvn::SubmissionFrame frame;
        frame.bucketTimestamp = bucket_timestamp;
        frame.matchHash = match_hash;
        frame.payload = "payload-" + std::to_string(bucket_timestamp);
        frame.keypart = "keypart-" + std::to_string(bucket_timestamp);
        frame.signature = "signature-" + std::to_string(bucket_timestamp);
        frame.msgId = "M_frame_" + std::to_string(bucket_timestamp);
        frame.issuedAt = 1796918013;
        frame.expiresAt = 1796918043;
        frame.sentAt = 1796918013;
        frame.attempts = 1;
        return frame;
    }

    dqvn::QsoRecord
    make_valid_record()
    {
        dqvn::QsoRecord record;
        record.recordVersion = 1;
        record.qsoRecordId = dqvn::qso_record_id(base_qso(), "main");
        record.qso = dqvn::qso_identifier_from_qso(base_qso(), "main");
        record.createdAt = 1796918012;
        record.updatedAt = 1796918050;
        record.buckets.push_back({1796917800, "hashA"});
        record.buckets.push_back({1796918100, "hashB"});

        dqvn::SubmissionRevision rev0;
        rev0.revision = 0;
        rev0.awards = nlohmann::json::object({
            {"dxcc", "US"},
            {"state", "NY"},
            {"nested", nlohmann::json::object({{"k", nlohmann::json::array({1, 2, 3})}})},
        });
        rev0.callsignSigningKeyFingerprint = "fingerprint-0";
        rev0.submittedAt = 1796918012;
        rev0.lastSubmittedAt = 1796918050;
        rev0.acceptedAt = 1796918015;
        dqvn::SubmissionFrame f0 = make_frame(1796917800, "hashA");
        f0.acks.push_back(make_ack("ACK", "Success"));
        dqvn::SubmissionFrame f1 = make_frame(1796918100, "hashB");
        f1.acks.push_back(make_ack("NACK", "Duplicate"));
        rev0.frames.push_back(f0);
        rev0.frames.push_back(f1);
        record.revisions.push_back(rev0);

        dqvn::SubmissionRevision rev1;
        rev1.revision = 1;
        rev1.awards = nlohmann::json::object({{"dxcc", "US"}});
        rev1.callsignSigningKeyFingerprint = "fingerprint-1";
        rev1.submittedAt = 1796919000;
        rev1.lastSubmittedAt = 1796919010;
        rev1.acceptedAt = std::nullopt;
        dqvn::SubmissionFrame g0 = make_frame(1796917800, "hashA");
        g0.acks.push_back(make_ack("NACK", "Refreshed"));
        g0.acks.push_back(make_ack("NACK", "Revision_needed", 1));
        g0.acks.push_back(make_ack("WEIRD", "Unknown"));
        dqvn::SubmissionError err;
        err.msgId = "M_error";
        err.nodeId = "N_def456";
        err.errorNum = 305;
        err.errorName = "ERR_STORE_PAUSED";
        err.errorMsg = "store paused";
        err.receivedAt = 1796919017;
        g0.errors.push_back(err);
        dqvn::SubmissionFrame g1 = make_frame(1796918100, "hashB");
        rev1.frames.push_back(g0);
        rev1.frames.push_back(g1);
        record.revisions.push_back(rev1);

        record.qslRefs.push_back({std::string(64, 'a'), 1796920005, false});
        record.qslRefs.push_back({std::string(64, 'b'), 1796920006, true});
        return record;
    }

    void
    assert_record_rejected(const nlohmann::json& j, const std::string& path)
    {
        bool threw = false;
        try {
            dqvn::QsoRecord::from_json(j, path);
        } catch (const std::runtime_error& e) {
            threw = true;
            CPPUNIT_ASSERT_MESSAGE(
                "error message should name the path: " + std::string(e.what()),
                std::string(e.what()).find(path) != std::string::npos);
        }
        CPPUNIT_ASSERT_MESSAGE("malformed record should be rejected", threw);
    }
}

class QsoRecordStoreSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QsoRecordStoreSuite);
    CPPUNIT_TEST(testRecordIdNormalizationEquivalence);
    CPPUNIT_TEST(testRecordIdSeparation);
    CPPUNIT_TEST(testKnownAnswerRecordId);
    CPPUNIT_TEST(testQsoIdentifierFromQso);
    CPPUNIT_TEST(testCodecRoundTripAndSchema);
    CPPUNIT_TEST(testUnknownAckTokensPreserved);
    CPPUNIT_TEST(testMalformedRecordsRejected);
    CPPUNIT_TEST(testRevisionBounds);
    CPPUNIT_TEST(testToJsonValidatesInMemoryRecord);
    CPPUNIT_TEST(testDerivedPredicates);
    CPPUNIT_TEST_SUITE_END();

public:
    void testRecordIdNormalizationEquivalence();
    void testRecordIdSeparation();
    void testKnownAnswerRecordId();
    void testQsoIdentifierFromQso();
    void testCodecRoundTripAndSchema();
    void testUnknownAckTokensPreserved();
    void testMalformedRecordsRejected();
    void testRevisionBounds();
    void testToJsonValidatesInMemoryRecord();
    void testDerivedPredicates();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QsoRecordStoreSuite);

void
QsoRecordStoreSuite::testRecordIdNormalizationEquivalence()
{
    const std::string base_id = dqvn::qso_record_id(base_qso(), "main");
    CPPUNIT_ASSERT_EQUAL(std::size_t(64), base_id.size());

    // Callsign case/spacing, band case/spacing, mode aliases and an explicit
    // their_band/their_mode equal to the local values all collapse.
    dqvn::Qso aliased(" k1abc ", "w2def", "20M", "LSB", int64_t(1796918000));
    aliased.set_their_band("20m");
    aliased.set_their_mode("ssb");
    CPPUNIT_ASSERT_EQUAL(base_id, dqvn::qso_record_id(aliased, "main"));

    // USB and LSB both normalize to SSB.
    dqvn::Qso usb("K1ABC", "W2DEF", "20m", "USB", int64_t(1796918000));
    dqvn::Qso lsb("K1ABC", "W2DEF", "20m", "LSB", int64_t(1796918000));
    CPPUNIT_ASSERT_EQUAL(base_id, dqvn::qso_record_id(usb, "main"));
    CPPUNIT_ASSERT_EQUAL(base_id, dqvn::qso_record_id(lsb, "main"));

    // 75m maps to 80m.
    dqvn::Qso band75("K1ABC", "W2DEF", "75m", "SSB", int64_t(1796918000));
    dqvn::Qso band80("K1ABC", "W2DEF", "80m", "SSB", int64_t(1796918000));
    CPPUNIT_ASSERT_EQUAL(dqvn::qso_record_id(band80, "main"),
                         dqvn::qso_record_id(band75, "main"));

    // Satellite spellings collapse to AO91.
    dqvn::Qso sat_dash("K1ABC", "W2DEF", "20m", "SSB", int64_t(1796918000));
    sat_dash.set_sat("AO-91");
    dqvn::Qso sat_space("K1ABC", "W2DEF", "20m", "SSB", int64_t(1796918000));
    sat_space.set_sat("AO 91");
    dqvn::Qso sat_plain("K1ABC", "W2DEF", "20m", "SSB", int64_t(1796918000));
    sat_plain.set_sat("AO91");
    CPPUNIT_ASSERT_EQUAL(dqvn::qso_record_id(sat_dash, "main"),
                         dqvn::qso_record_id(sat_space, "main"));
    CPPUNIT_ASSERT_EQUAL(dqvn::qso_record_id(sat_dash, "main"),
                         dqvn::qso_record_id(sat_plain, "main"));
    CPPUNIT_ASSERT(dqvn::qso_record_id(sat_plain, "main") != base_id);
}

void
QsoRecordStoreSuite::testRecordIdSeparation()
{
    const std::string base_id = dqvn::qso_record_id(base_qso(), "main");

    CPPUNIT_ASSERT(dqvn::qso_record_id(base_qso(), "test") != base_id);

    dqvn::Qso shifted = base_qso();
    shifted.set_timestamp(int64_t(1796918001));
    CPPUNIT_ASSERT(dqvn::qso_record_id(shifted, "main") != base_id);

    dqvn::Qso other_my = base_qso();
    other_my.set_my_call("K1ABD");
    CPPUNIT_ASSERT(dqvn::qso_record_id(other_my, "main") != base_id);

    dqvn::Qso other_their = base_qso();
    other_their.set_their_call("W2DEG");
    CPPUNIT_ASSERT(dqvn::qso_record_id(other_their, "main") != base_id);

    dqvn::Qso other_band = base_qso();
    other_band.set_band("40m");
    CPPUNIT_ASSERT(dqvn::qso_record_id(other_band, "main") != base_id);

    dqvn::Qso other_mode = base_qso();
    other_mode.set_mode("CW");
    CPPUNIT_ASSERT(dqvn::qso_record_id(other_mode, "main") != base_id);

    dqvn::Qso other_their_band = base_qso();
    other_their_band.set_their_band("40m");
    CPPUNIT_ASSERT(dqvn::qso_record_id(other_their_band, "main") != base_id);

    dqvn::Qso other_their_mode = base_qso();
    other_their_mode.set_their_mode("CW");
    CPPUNIT_ASSERT(dqvn::qso_record_id(other_their_mode, "main") != base_id);

    dqvn::Qso other_sat = base_qso();
    other_sat.set_sat("AO91");
    CPPUNIT_ASSERT(dqvn::qso_record_id(other_sat, "main") != base_id);

    dqvn::Qso swapped("W2DEF", "K1ABC", "20m", "SSB", int64_t(1796918000));
    CPPUNIT_ASSERT(dqvn::qso_record_id(swapped, "main") != base_id);
}

void
QsoRecordStoreSuite::testKnownAnswerRecordId()
{
    // Literal canonical array:
    // ["dqvn-client-qso-v1","main","K1ABC","W2DEF","20m","","SSB","","",1796918000]
    const std::string expected_id =
        "cb7128c094a490574a52f6d77d71818dfe60cde3933543ed2ad6d230a0f2dbce";
    CPPUNIT_ASSERT_EQUAL(expected_id, dqvn::qso_record_id(base_qso(), "main"));
    // The path is the nibble sharding of the ID: <n0>/<n1>/<n2>/<rest>.json.
    const std::string expected_relative =
        (std::filesystem::path("c") / "b" / "7" / (expected_id.substr(3) + ".json")).string();
    CPPUNIT_ASSERT_EQUAL(expected_relative,
                         dqvn::client_record::record_relative_path(expected_id));

    const dqvn::QsoIdentifier identifier =
        dqvn::qso_identifier_from_qso(base_qso(), "main");
    CPPUNIT_ASSERT_EQUAL(std::string("main"), identifier.network);
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), identifier.myCall);
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), identifier.theirCall);
    CPPUNIT_ASSERT_EQUAL(std::string("20m"), identifier.band);
    CPPUNIT_ASSERT_EQUAL(std::string(""), identifier.theirBand);
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), identifier.mode);
    CPPUNIT_ASSERT_EQUAL(std::string(""), identifier.theirMode);
    CPPUNIT_ASSERT_EQUAL(std::string(""), identifier.sat);
    CPPUNIT_ASSERT_EQUAL(int64_t(1796918000), identifier.qsoTimestamp);
    CPPUNIT_ASSERT_EQUAL(std::string("2026-12-10"), identifier.utcDate);
    CPPUNIT_ASSERT_EQUAL(dqvn::qso_record_id(base_qso(), "main"),
                         dqvn::qso_record_id(identifier));
}

void
QsoRecordStoreSuite::testQsoIdentifierFromQso()
{
    CPPUNIT_ASSERT_THROW(dqvn::qso_identifier_from_qso(base_qso(), ""),
                         std::invalid_argument);

    dqvn::Qso no_call("", "W2DEF", "20m", "SSB", int64_t(1796918000));
    CPPUNIT_ASSERT_THROW(dqvn::qso_identifier_from_qso(no_call, "main"),
                         std::invalid_argument);

    dqvn::Qso bad_band("K1ABC", "W2DEF", "bogus", "SSB", int64_t(1796918000));
    CPPUNIT_ASSERT_THROW(dqvn::qso_identifier_from_qso(bad_band, "main"),
                         std::invalid_argument);

    dqvn::Qso bad_mode("K1ABC", "W2DEF", "20m", "NOPE", int64_t(1796918000));
    CPPUNIT_ASSERT_THROW(dqvn::qso_identifier_from_qso(bad_mode, "main"),
                         std::invalid_argument);
}

void
QsoRecordStoreSuite::testCodecRoundTripAndSchema()
{
    const dqvn::QsoRecord record = make_valid_record();
    const nlohmann::json j = record.to_json();

    // Top-level schema: network is top-level, qso holds the normalized fields.
    CPPUNIT_ASSERT_EQUAL(1, j.at("recordVersion").get<int>());
    CPPUNIT_ASSERT_EQUAL(std::string("main"), j.at("network").get<std::string>());
    CPPUNIT_ASSERT(!j.at("qso").contains("network"));
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"),
                         j.at("qso").at("myCall").get<std::string>());
    CPPUNIT_ASSERT(j.at("createdAt").is_number_integer());
    CPPUNIT_ASSERT(j.at("updatedAt").is_number_integer());
    CPPUNIT_ASSERT_EQUAL(std::string(64, 'a'),
                         j.at("qslRefs").at(0).at("qslRecordId").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(true, j.at("qslRefs").at(1).at("ambiguous").get<bool>());
    CPPUNIT_ASSERT_EQUAL(false, j.at("qslRefs").at(0).at("superseded").get<bool>());

    // revisionNeeded is optional and omitted until an advisory sets it.
    CPPUNIT_ASSERT(!j.contains("revisionNeeded"));
    {
        nlohmann::json with_needed = j;
        with_needed["revisionNeeded"] = 2;
        const dqvn::QsoRecord parsed_needed = dqvn::QsoRecord::from_json(with_needed);
        CPPUNIT_ASSERT(parsed_needed.revisionNeeded.has_value());
        CPPUNIT_ASSERT_EQUAL(int64_t(2), *parsed_needed.revisionNeeded);
    }

    // Scheme details: acceptedAt is null until set, highestRevision omitted
    // when absent and present when set, awards preserved verbatim, and frames
    // carry no callsign signing key fingerprint.
    const nlohmann::json& rev0 = j.at("revisions").at(0);
    const nlohmann::json& rev1 = j.at("revisions").at(1);
    CPPUNIT_ASSERT(rev0.at("acceptedAt").is_number_integer());
    CPPUNIT_ASSERT(rev1.at("acceptedAt").is_null());
    CPPUNIT_ASSERT(rev0.at("awards") == record.revisions[0].awards);
    CPPUNIT_ASSERT(rev0.at("submittedAt").is_number_integer());
    CPPUNIT_ASSERT(rev0.contains("callsignSigningKeyFingerprint"));
    CPPUNIT_ASSERT(!rev0.at("frames").at(0).contains(
        "callsignSigningKeyFingerprint"));
    CPPUNIT_ASSERT(!rev0.at("frames").at(0).at("acks").at(0).contains(
        "highestRevision"));
    CPPUNIT_ASSERT(rev1.at("frames").at(0).at("acks").at(1).contains(
        "highestRevision"));
    CPPUNIT_ASSERT_EQUAL(1, rev1.at("frames").at(0).at("acks").at(1)
                                .at("highestRevision").get<int>());
    CPPUNIT_ASSERT_EQUAL(std::string("ERR_STORE_PAUSED"),
                         rev1.at("frames").at(0).at("errors").at(0)
                             .at("errorName").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("N_def456"),
                         rev1.at("frames").at(0).at("errors").at(0)
                             .at("nodeId").get<std::string>());

    const dqvn::QsoRecord parsed =
        dqvn::QsoRecord::from_json(j, "/tmp/record.json");
    CPPUNIT_ASSERT(parsed.to_json() == j);
    CPPUNIT_ASSERT_EQUAL(record.revisions[0].acceptedAt.value(),
                         parsed.revisions[0].acceptedAt.value());
    CPPUNIT_ASSERT(!parsed.revisions[1].acceptedAt.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), parsed.revisions[1].frames[0].acks.size());
    CPPUNIT_ASSERT(!parsed.revisions[1].frames[0].acks[0].highestRevision.has_value());
    CPPUNIT_ASSERT(parsed.revisions[1].frames[0].acks[1].highestRevision.has_value());
    CPPUNIT_ASSERT_EQUAL(1, *parsed.revisions[1].frames[0].acks[1].highestRevision);
    CPPUNIT_ASSERT_EQUAL(std::string("WEIRD"),
                         parsed.revisions[1].frames[0].acks[2].state);
    CPPUNIT_ASSERT_EQUAL(std::string("Unknown"),
                         parsed.revisions[1].frames[0].acks[2].status);
    CPPUNIT_ASSERT(!parsed.revisions[1].frames[0].acks[2].highestRevision.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), parsed.qslRefs.size());

    // A record with no qslRefs still emits the array.
    dqvn::QsoRecord empty_refs = record;
    empty_refs.qslRefs.clear();
    CPPUNIT_ASSERT(dqvn::QsoRecord::from_json(empty_refs.to_json()).qslRefs.empty());
}

void
QsoRecordStoreSuite::testUnknownAckTokensPreserved()
{
    const dqvn::QsoRecord record = make_valid_record();
    const nlohmann::json j = record.to_json();
    const dqvn::QsoRecord parsed = dqvn::QsoRecord::from_json(j);
    const dqvn::SubmissionAck& unknown = parsed.revisions[1].frames[0].acks[2];
    CPPUNIT_ASSERT_EQUAL(std::string("WEIRD"), unknown.state);
    CPPUNIT_ASSERT_EQUAL(std::string("Unknown"), unknown.status);

    // An ACK with an unknown status is not a holding answer.
    dqvn::SubmissionFrame frame;
    frame.acks.push_back(make_ack("ACK", "Maybe"));
    CPPUNIT_ASSERT(!dqvn::bucket_held(frame));
    CPPUNIT_ASSERT(!dqvn::bucket_revision_needed(frame));
    CPPUNIT_ASSERT(!dqvn::bucket_pending(frame));

    // A lowercase spelling is a different, unknown token.
    dqvn::SubmissionFrame lower;
    lower.acks.push_back(make_ack("ack", "success"));
    CPPUNIT_ASSERT(!dqvn::bucket_held(lower));
}

void
QsoRecordStoreSuite::testMalformedRecordsRejected()
{
    const dqvn::QsoRecord record = make_valid_record();
    const nlohmann::json valid = record.to_json();
    const std::string path = "/tmp/store/ab/cd/ef/record.json";

    // Sanity: the base record parses.
    CPPUNIT_ASSERT_NO_THROW(dqvn::QsoRecord::from_json(valid, path));

    // Root, version and ID.
    assert_record_rejected(nlohmann::json::array(), path);
    {
        nlohmann::json bad = valid;
        bad["recordVersion"] = 2;
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["recordVersion"] = 0;
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["recordVersion"] = "1";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["qsoRecordId"] = std::string(63, 'a');
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["qsoRecordId"] = std::string(64, 'A');
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad.erase("qslRefs");
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad.erase("network");
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["network"] = "";
        assert_record_rejected(bad, path);
    }

    // QSO identifier canonical fields.
    {
        nlohmann::json bad = valid;
        bad["qso"]["myCall"] = "k1abc";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["qso"]["band"] = "bogus";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["qso"]["mode"] = "LSB";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["qso"]["theirBand"] = "20m";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["qso"]["sat"] = "ao-91";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["qso"]["utcDate"] = "2026/12/10";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["qso"]["qsoTimestamp"] = "1796918000";
        assert_record_rejected(bad, path);
    }

    // Bucket ordering and pairing.
    {
        nlohmann::json bad = valid;
        std::swap(bad["buckets"][0], bad["buckets"][1]);
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["buckets"][1]["matchHash"] = "other";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["buckets"][0].erase("matchHash");
        assert_record_rejected(bad, path);
    }

    // Revisions, frames and acceptedAt.
    {
        nlohmann::json bad = valid;
        std::swap(bad["revisions"][0], bad["revisions"][1]);
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][0]["revision"] = -1;
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][0]["awards"] = nlohmann::json::array();
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][0].erase("acceptedAt");
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][0]["acceptedAt"] = "2026-12-10";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][0]["frames"].erase(1);
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][0]["frames"][0]["bucketTimestamp"] = 1796917999;
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][0]["frames"][0]["matchHash"] = "wrong";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][0]["frames"][0]["attempts"] = -1;
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][0]["frames"][0].erase("payload");
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][0]["frames"][0]["signature"] = 5;
        assert_record_rejected(bad, path);
    }

    // ACK/error fields.
    {
        nlohmann::json bad = valid;
        bad["revisions"][0]["frames"][0]["acks"][0]["state"] = 7;
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][0]["frames"][0]["acks"][0].erase("status");
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][1]["frames"][0]["acks"][1]["highestRevision"] = -1;
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][1]["frames"][0]["acks"][1]["highestRevision"] = "1";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][1]["frames"][0]["errors"][0]["errorNum"] = "305";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][1]["frames"][0]["errors"][0].erase("nodeId");
        assert_record_rejected(bad, path);
    }

    // qslRefs.
    {
        nlohmann::json bad = valid;
        bad["qslRefs"][0]["qslRecordId"] = std::string(64, 'G');
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["qslRefs"][1]["qslRecordId"] = bad["qslRefs"][0]["qslRecordId"];
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["qslRefs"][0]["ambiguous"] = "false";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["qslRefs"][0].erase("recordedAt");
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["qslRefs"][0]["superseded"] = "false";
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisionNeeded"] = 0;
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisionNeeded"] = "1";
        assert_record_rejected(bad, path);
    }
}

void
QsoRecordStoreSuite::testRevisionBounds()
{
    const dqvn::QsoRecord record = make_valid_record();
    const nlohmann::json valid = record.to_json();
    const std::string path = "/tmp/store/ab/cd/ef/record.json";

    // A revision and a highestRevision at the shared protocol maximum are
    // accepted and survive the round trip.
    {
        nlohmann::json at_max = valid;
        at_max["revisions"][1]["revision"] =
            static_cast<int64_t>(dqvn::kMaxRevision);
        at_max["revisions"][1]["frames"][0]["acks"][1]["highestRevision"] =
            static_cast<int64_t>(dqvn::kMaxRevision);
        const dqvn::QsoRecord parsed = dqvn::QsoRecord::from_json(at_max, path);
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::kMaxRevision),
                             parsed.revisions[1].revision);
        CPPUNIT_ASSERT(parsed.revisions[1].frames[0].acks[1].highestRevision.has_value());
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::kMaxRevision),
                             *parsed.revisions[1].frames[0].acks[1].highestRevision);
        CPPUNIT_ASSERT_NO_THROW(parsed.validate());
    }

    // One above the maximum, a huge JSON integer, and highestRevision INT_MAX
    // are rejected by from_json() and validate().
    {
        nlohmann::json bad = valid;
        bad["revisions"][1]["revision"] =
            static_cast<int64_t>(dqvn::kMaxRevision) + 1;
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][1]["frames"][0]["acks"][1]["highestRevision"] =
            std::numeric_limits<int>::max();
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisions"][1]["frames"][0]["acks"][1]["highestRevision"] =
            static_cast<int64_t>(dqvn::kMaxRevision) + 1;
        assert_record_rejected(bad, path);
    }
    {
        nlohmann::json bad = valid;
        bad["revisionNeeded"] = static_cast<int64_t>(dqvn::kMaxRevision) + 1;
        assert_record_rejected(bad, path);
    }
    {
        dqvn::QsoRecord bad = make_valid_record();
        bad.revisions[1].revision = static_cast<int>(dqvn::kMaxRevision) + 1;
        CPPUNIT_ASSERT_THROW(bad.validate(), std::runtime_error);
        CPPUNIT_ASSERT_THROW(bad.to_json(), std::runtime_error);
    }
    {
        dqvn::QsoRecord bad = make_valid_record();
        bad.revisions[1].frames[0].acks[1].highestRevision =
            std::numeric_limits<int>::max();
        CPPUNIT_ASSERT_THROW(bad.validate(), std::runtime_error);
    }

    // next_required_revision does not overflow on out-of-range values and
    // names no successor when the base is at the protocol maximum.
    {
        dqvn::SubmissionRevision rev;
        rev.revision = 0;
        dqvn::SubmissionFrame frame;
        frame.acks.push_back(
            make_ack("NACK", "Revision_needed", std::numeric_limits<int>::max()));
        rev.frames.push_back(frame);
        CPPUNIT_ASSERT(!dqvn::next_required_revision(rev).has_value());

        frame.acks.clear();
        frame.acks.push_back(
            make_ack("NACK", "Revision_needed", static_cast<int>(dqvn::kMaxRevision)));
        rev.frames.assign(1, frame);
        CPPUNIT_ASSERT(!dqvn::next_required_revision(rev).has_value());

        frame.acks.clear();
        frame.acks.push_back(make_ack(
            "NACK", "Revision_needed", static_cast<int>(dqvn::kMaxRevision) - 1));
        rev.frames.assign(1, frame);
        CPPUNIT_ASSERT(dqvn::next_required_revision(rev).has_value());
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::kMaxRevision),
                             *dqvn::next_required_revision(rev));

        dqvn::SubmissionRevision max_rev;
        max_rev.revision = static_cast<int>(dqvn::kMaxRevision);
        dqvn::SubmissionFrame no_high;
        no_high.acks.push_back(make_ack("NACK", "Revision_needed"));
        max_rev.frames.push_back(no_high);
        CPPUNIT_ASSERT(!dqvn::next_required_revision(max_rev).has_value());
    }
}

void
QsoRecordStoreSuite::testToJsonValidatesInMemoryRecord()
{
    {
        dqvn::QsoRecord bad = make_valid_record();
        bad.recordVersion = 2;
        CPPUNIT_ASSERT_THROW(bad.to_json(), std::runtime_error);
    }
    {
        dqvn::QsoRecord bad = make_valid_record();
        bad.qsoRecordId = "not-a-digest";
        CPPUNIT_ASSERT_THROW(bad.to_json(), std::runtime_error);
    }
    {
        dqvn::QsoRecord bad = make_valid_record();
        bad.qso.myCall = "k1abc";
        CPPUNIT_ASSERT_THROW(bad.to_json(), std::runtime_error);
    }
    {
        dqvn::QsoRecord bad = make_valid_record();
        bad.revisions[0].frames.pop_back();
        CPPUNIT_ASSERT_THROW(bad.to_json(), std::runtime_error);
    }
    {
        dqvn::QsoRecord bad = make_valid_record();
        bad.revisions[0].frames[0].attempts = -1;
        CPPUNIT_ASSERT_THROW(bad.to_json(), std::runtime_error);
    }
    {
        dqvn::QsoRecord bad = make_valid_record();
        bad.qslRefs.push_back(bad.qslRefs[0]);
        CPPUNIT_ASSERT_THROW(bad.to_json(), std::runtime_error);
    }
    {
        dqvn::QsoRecord bad = make_valid_record();
        bad.buckets[0].bucketTimestamp = bad.buckets[1].bucketTimestamp;
        CPPUNIT_ASSERT_THROW(bad.to_json(), std::runtime_error);
    }
}

void
QsoRecordStoreSuite::testDerivedPredicates()
{
    // Holding answers.
    dqvn::SubmissionFrame hold;
    hold.acks.push_back(make_ack("ACK", "Success"));
    CPPUNIT_ASSERT(dqvn::bucket_held(hold));
    CPPUNIT_ASSERT(!dqvn::bucket_revision_needed(hold));
    CPPUNIT_ASSERT(!dqvn::bucket_pending(hold));

    dqvn::SubmissionFrame duplicate;
    duplicate.acks.push_back(make_ack("NACK", "Duplicate"));
    CPPUNIT_ASSERT(dqvn::bucket_held(duplicate));

    dqvn::SubmissionFrame refreshed;
    refreshed.acks.push_back(make_ack("NACK", "Refreshed"));
    CPPUNIT_ASSERT(dqvn::bucket_held(refreshed));

    dqvn::SubmissionFrame rev_needed;
    rev_needed.acks.push_back(make_ack("NACK", "Revision_needed", 2));
    CPPUNIT_ASSERT(!dqvn::bucket_held(rev_needed));
    CPPUNIT_ASSERT(dqvn::bucket_revision_needed(rev_needed));
    CPPUNIT_ASSERT(!dqvn::bucket_pending(rev_needed));

    // Errors and unknown state/status are not held and not pending.
    dqvn::SubmissionFrame errored;
    dqvn::SubmissionError err;
    err.msgId = "M_error";
    err.nodeId = "N_abc123";
    err.errorNum = 305;
    err.errorName = "ERR_STORE_PAUSED";
    err.errorMsg = "paused";
    err.receivedAt = 1796918017;
    errored.errors.push_back(err);
    CPPUNIT_ASSERT(!dqvn::bucket_held(errored));
    CPPUNIT_ASSERT(!dqvn::bucket_revision_needed(errored));
    CPPUNIT_ASSERT(!dqvn::bucket_pending(errored));

    dqvn::SubmissionFrame unknown;
    unknown.acks.push_back(make_ack("ACK", "Weird"));
    CPPUNIT_ASSERT(!dqvn::bucket_held(unknown));
    CPPUNIT_ASSERT(!dqvn::bucket_revision_needed(unknown));
    CPPUNIT_ASSERT(!dqvn::bucket_pending(unknown));

    // A frame with no acks/errors is pending.
    dqvn::SubmissionFrame fresh;
    CPPUNIT_ASSERT(dqvn::bucket_pending(fresh));
    CPPUNIT_ASSERT(!dqvn::bucket_held(fresh));
    CPPUNIT_ASSERT(!dqvn::bucket_revision_needed(fresh));

    // Revision held: all frames must be held, and an empty revision is not.
    dqvn::SubmissionRevision revision;
    revision.revision = 1;
    CPPUNIT_ASSERT(!dqvn::revision_held(revision));
    revision.frames.push_back(hold);
    CPPUNIT_ASSERT(dqvn::revision_held(revision));
    revision.frames.push_back(duplicate);
    CPPUNIT_ASSERT(dqvn::revision_held(revision));
    revision.frames[1] = fresh;
    CPPUNIT_ASSERT(!dqvn::revision_held(revision));

    // next_required_revision.
    CPPUNIT_ASSERT(!dqvn::next_required_revision(revision).has_value());
    revision.frames.clear();
    revision.frames.push_back(hold);
    CPPUNIT_ASSERT(!dqvn::next_required_revision(revision).has_value());

    revision.frames.push_back(rev_needed);
    CPPUNIT_ASSERT(dqvn::next_required_revision(revision).has_value());
    CPPUNIT_ASSERT_EQUAL(3, dqvn::next_required_revision(revision).value());

    // Minimum across Revision_needed NACKs, and fallback when highestRevision
    // is absent (revision.revision + 1).
    revision.frames[0].acks.push_back(make_ack("NACK", "Revision_needed", 4));
    CPPUNIT_ASSERT_EQUAL(3, dqvn::next_required_revision(revision).value());

    dqvn::SubmissionRevision no_highest;
    no_highest.revision = 5;
    no_highest.frames.push_back(rev_needed);
    no_highest.frames[0].acks[0].highestRevision.reset();
    CPPUNIT_ASSERT_EQUAL(6, dqvn::next_required_revision(no_highest).value());
}
