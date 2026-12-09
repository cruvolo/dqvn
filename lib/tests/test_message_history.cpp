// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::MessageHistory (lib/src/MessageHistory.cpp) and the
// Message-level checks that feed it: the seenBy validation (subtask j) and the
// relay-time TTL clamp (subtask b).  Run via `make test`.
//
// The history is the bounded, in-memory set of recently accepted message ids
// and nonces.  It exists so a duplicate frame (same msgId) or a replay (same
// nonce in a new frame) is refused instead of being processed and relayed a
// second time.  It holds no state on disk: a restart begins empty.

#include <memory>
#include <string>
#include <vector>

#include <Base64.h>
#include <ComponentState.h>
#include <Message.h>
#include <MessageHistory.h>
#include <ProtocolErrors.h>

#include "crypto/Ed25519KeyPair.h"

#include "test_message_common.h"

#include <cppunit/extensions/HelperMacros.h>

namespace
{
    // Build a one-hop Message signed by a fresh keypair for `id`.
    dqvn::Message make_message(const dqvn::ComponentState& state,
                               const std::string& dest = "N_noderelay")
    {
        auto payload = std::make_unique<dqvn::PingPayload>();
        payload->id = 1;
        return dqvn::Message(std::move(payload), state, dest);
    }

    // Build a valid broadcast Message (ttl 30), which survives relay preparation
    // with hops to spare.
    dqvn::Message make_broadcast_message(const dqvn::ComponentState& state)
    {
        auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
        qso->matchHash = "match-hash";
        qso->revision = 1;
        qso->payload = "payload";
        qso->keypart = "keypart";
        qso->signature = "callsign-signature";
        qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
        return dqvn::Message(std::move(qso), state, "*");
    }

    dqvn::ComponentState make_state(const std::string& id)
    {
        dqvn::ComponentState state(id);
        state.set_keypair(
            std::make_shared<dqvn::crypto::Ed25519KeyPair>(
                dqvn::crypto::Ed25519KeyPair::generate()));
        return state;
    }

    // A distinct, valid 16-byte nonce per small integer, url-safe base64
    // encoded the way a sender writes one.  Placeholder text such as
    // "nonce-1" will not do: it decodes to five bytes, and "nonce-2" decodes
    // to the same five bytes, so the history keys decoded nonces and these
    // values must really differ.
    std::string nonce_for(int n)
    {
        std::vector<uint8_t> bytes(16, 0);
        bytes[0] = static_cast<uint8_t>(n);
        return dqvn::Base64::encode_urlsafe(bytes);
    }
}

// ---- MessageHistory -------------------------------------------------------

class MessageHistorySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageHistorySuite);
    CPPUNIT_TEST(testEmptyByDefault);
    CPPUNIT_TEST(testRecordsIdsAndNonces);
    CPPUNIT_TEST(testDuplicateMessageIdThrows);
    CPPUNIT_TEST(testDuplicateNonceThrows);
    CPPUNIT_TEST(testRefusedMessageLeavesHistoryUnchanged);
    CPPUNIT_TEST(testWindowEvictsOldestId);
    CPPUNIT_TEST(testWindowEvictsOldestNonce);
    CPPUNIT_TEST(testIndependentIdAndNonceWindows);
    CPPUNIT_TEST(testZeroDisablesTracking);
    CPPUNIT_TEST(testLoweringLimitEvictsOldest);
    CPPUNIT_TEST(testClearEmptiesHistory);
    CPPUNIT_TEST(testEmptyValueIsNotTracked);
    CPPUNIT_TEST(testNonceEncodingSpellingsAreOneEntry);
    CPPUNIT_TEST(testNonceWhitespaceSpellingIsSameEntry);
    CPPUNIT_TEST(testShortAndLongNoncesTracked);
    CPPUNIT_TEST(testMalformedNonceTextTracked);
    CPPUNIT_TEST_SUITE_END();

public:
    void testEmptyByDefault();
    void testRecordsIdsAndNonces();
    void testDuplicateMessageIdThrows();
    void testDuplicateNonceThrows();
    void testRefusedMessageLeavesHistoryUnchanged();
    void testWindowEvictsOldestId();
    void testWindowEvictsOldestNonce();
    void testIndependentIdAndNonceWindows();
    void testZeroDisablesTracking();
    void testLoweringLimitEvictsOldest();
    void testClearEmptiesHistory();
    void testEmptyValueIsNotTracked();
    void testNonceEncodingSpellingsAreOneEntry();
    void testNonceWhitespaceSpellingIsSameEntry();
    void testShortAndLongNoncesTracked();
    void testMalformedNonceTextTracked();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageHistorySuite);

void
MessageHistorySuite::testEmptyByDefault()
{
    const dqvn::MessageHistory history;
    CPPUNIT_ASSERT_EQUAL(0, history.num_message_ids_tracked());
    CPPUNIT_ASSERT_EQUAL(0, history.num_nonces_tracked());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), history.message_id_count());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), history.nonce_count());
}

void
MessageHistorySuite::testRecordsIdsAndNonces()
{
    dqvn::MessageHistory history(4, 4);
    CPPUNIT_ASSERT_EQUAL(4, history.num_message_ids_tracked());
    CPPUNIT_ASSERT_EQUAL(4, history.num_nonces_tracked());

    history.record("id-1", nonce_for(1));
    history.record("id-2", nonce_for(2));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), history.message_id_count());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), history.nonce_count());
}

// A repeated msgId is a duplicate frame and must be refused with
// ERR_MESSAGEID_INVALID (110).
void
MessageHistorySuite::testDuplicateMessageIdThrows()
{
    dqvn::MessageHistory history(4, 4);
    history.record("id-1", nonce_for(1));

    try {
        history.record("id-1", nonce_for(2));
        CPPUNIT_FAIL("a repeated msgId was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_MESSAGEID_INVALID, e.error());
        CPPUNIT_ASSERT_EQUAL(110, e.error_num());
    }
}

// A repeated nonce in a new frame is a replay and must be refused with
// ERR_NONCE_INVALID (111).
void
MessageHistorySuite::testDuplicateNonceThrows()
{
    dqvn::MessageHistory history(4, 4);
    history.record("id-1", nonce_for(1));

    try {
        history.record("id-2", nonce_for(1));
        CPPUNIT_FAIL("a repeated nonce was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_NONCE_INVALID, e.error());
        CPPUNIT_ASSERT_EQUAL(111, e.error_num());
    }
}

// A message refused for its nonce must not leave its fresh msgId behind: a
// corrected retry carrying the same msgId would otherwise be refused as a
// duplicate.
void
MessageHistorySuite::testRefusedMessageLeavesHistoryUnchanged()
{
    dqvn::MessageHistory history(4, 4);
    history.record("id-1", nonce_for(1));
    const std::size_t ids_before = history.message_id_count();
    const std::size_t nonces_before = history.nonce_count();

    CPPUNIT_ASSERT_THROW(history.record("id-2", nonce_for(1)),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_EQUAL(ids_before, history.message_id_count());
    CPPUNIT_ASSERT_EQUAL(nonces_before, history.nonce_count());

    // The fresh msgId was not recorded, so the corrected retry succeeds.
    CPPUNIT_ASSERT_NO_THROW(history.record("id-2", nonce_for(2)));
}

// The window holds the most recent N ids: the oldest is forgotten once a new
// one arrives, so a value older than the window is accepted again.
void
MessageHistorySuite::testWindowEvictsOldestId()
{
    dqvn::MessageHistory history(2, 2);
    history.record("id-1", nonce_for(1));
    history.record("id-2", nonce_for(2));
    CPPUNIT_ASSERT_THROW(history.record("id-1", nonce_for(3)),
                         dqvn::ProtocolException);

    // id-3 pushes id-1 out of the window; id-2 is still held.
    history.record("id-3", nonce_for(3));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), history.message_id_count());
    CPPUNIT_ASSERT_THROW(history.record("id-2", nonce_for(4)),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_NO_THROW(history.record("id-1", nonce_for(4)));
}

void
MessageHistorySuite::testWindowEvictsOldestNonce()
{
    dqvn::MessageHistory history(2, 2);
    history.record("id-1", nonce_for(1));
    history.record("id-2", nonce_for(2));
    CPPUNIT_ASSERT_THROW(history.record("id-3", nonce_for(1)),
                         dqvn::ProtocolException);

    history.record("id-3", nonce_for(3));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), history.nonce_count());
    CPPUNIT_ASSERT_THROW(history.record("id-4", nonce_for(2)),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_NO_THROW(history.record("id-4", nonce_for(1)));
}

// The two windows are separate: a nonce window of 1 must not shorten the id
// window of 4.
void
MessageHistorySuite::testIndependentIdAndNonceWindows()
{
    dqvn::MessageHistory history(4, 1);
    history.record("id-1", nonce_for(1));
    history.record("id-2", nonce_for(2));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), history.message_id_count());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), history.nonce_count());

    // The id window still holds id-1; the nonce window has forgotten nonce-1.
    CPPUNIT_ASSERT_THROW(history.record("id-1", nonce_for(3)),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_NO_THROW(history.record("id-3", nonce_for(1)));
}

// A tracked count of 0 disables that field: nothing is remembered and a repeat
// is accepted.
void
MessageHistorySuite::testZeroDisablesTracking()
{
    dqvn::MessageHistory history(0, 0);
    CPPUNIT_ASSERT_NO_THROW(history.record("id-1", nonce_for(1)));
    CPPUNIT_ASSERT_NO_THROW(history.record("id-1", nonce_for(1)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), history.message_id_count());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), history.nonce_count());

    // One field enabled and the other disabled: only the enabled one refuses.
    dqvn::MessageHistory mixed(2, 0);
    mixed.record("id-1", nonce_for(1));
    CPPUNIT_ASSERT_THROW(mixed.record("id-1", nonce_for(2)),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_NO_THROW(mixed.record("id-2", nonce_for(1)));
}

// Lowering the window size evicts the oldest entries so the invariant "at most
// N held" holds immediately, and the evicted ones are accepted again.
void
MessageHistorySuite::testLoweringLimitEvictsOldest()
{
    dqvn::MessageHistory history(4, 4);
    history.record("id-1", nonce_for(1));
    history.record("id-2", nonce_for(2));
    history.record("id-3", nonce_for(3));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), history.message_id_count());

    history.set_limits(1, 1);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), history.message_id_count());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), history.nonce_count());

    // Only the newest remains tracked; the older two were evicted.
    CPPUNIT_ASSERT_THROW(history.record("id-3", nonce_for(4)),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_NO_THROW(history.record("id-1", nonce_for(1)));

    // Setting a size to 0 clears that field.
    history.set_limits(0, 0);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), history.message_id_count());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), history.nonce_count());
}

void
MessageHistorySuite::testClearEmptiesHistory()
{
    dqvn::MessageHistory history(4, 4);
    history.record("id-1", nonce_for(1));
    history.clear();
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), history.message_id_count());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), history.nonce_count());
    CPPUNIT_ASSERT_NO_THROW(history.record("id-1", nonce_for(1)));
}

// An absent value is not a duplicate: a hello or a locally built message may
// carry no id or nonce, and two of those must not collide.
void
MessageHistorySuite::testEmptyValueIsNotTracked()
{
    dqvn::MessageHistory history(4, 4);
    CPPUNIT_ASSERT_NO_THROW(history.record("", ""));
    CPPUNIT_ASSERT_NO_THROW(history.record("", ""));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), history.message_id_count());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), history.nonce_count());

    // An empty value alongside a tracked one neither collides nor is recorded.
    history.record("id-1", nonce_for(1));
    CPPUNIT_ASSERT_NO_THROW(history.record("", nonce_for(2)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), history.message_id_count());
}

// The url-safe and standard alphabets are two spellings of the same nonce.
// The history keys the decoded bytes, so a replay that merely re-spells the
// nonce is a duplicate, not a fresh entry.
void
MessageHistorySuite::testNonceEncodingSpellingsAreOneEntry()
{
    // 0xff bytes encode with '/' in the standard alphabet and '_' in the
    // url-safe one, so the two spellings differ.
    const std::vector<uint8_t> bytes(16, 0xff);
    const std::string urlsafe = dqvn::Base64::encode_urlsafe(bytes);
    const std::string standard = dqvn::Base64::encode_std_padded(bytes);
    CPPUNIT_ASSERT(urlsafe != standard);
    CPPUNIT_ASSERT(dqvn::Base64::decode(urlsafe) == bytes);
    CPPUNIT_ASSERT(dqvn::Base64::decode(standard) == bytes);

    dqvn::MessageHistory urlsafe_first(4, 4);
    urlsafe_first.record("id-1", urlsafe);
    try {
        urlsafe_first.record("id-2", standard);
        CPPUNIT_FAIL("a re-spelled nonce was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_NONCE_INVALID, e.error());
    }
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), urlsafe_first.nonce_count());

    // The entry is keyed by bytes, so the order of the spellings does not
    // matter.
    dqvn::MessageHistory standard_first(4, 4);
    standard_first.record("id-1", standard);
    CPPUNIT_ASSERT_THROW(standard_first.record("id-2", urlsafe),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), standard_first.nonce_count());
}

// Base64::decode() ignores ASCII whitespace, so a whitespace-padded spelling
// decodes to the same bytes and is the same history entry.
void
MessageHistorySuite::testNonceWhitespaceSpellingIsSameEntry()
{
    const std::vector<uint8_t> bytes(16, 0x5a);
    const std::string canonical = dqvn::Base64::encode_urlsafe(bytes);
    const std::string spaced = canonical.substr(0, 4) + " \t\r\n" + canonical.substr(4);
    CPPUNIT_ASSERT(spaced != canonical);
    CPPUNIT_ASSERT(dqvn::Base64::decode(spaced) == bytes);

    dqvn::MessageHistory history(4, 4);
    history.record("id-1", canonical);
    CPPUNIT_ASSERT_THROW(history.record("id-2", spaced),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), history.nonce_count());
}

// validate_common() requires 16 decoded bytes, but the history checks
// duplicates independently of length: a duplicate short or long nonce is
// refused too, should one reach the history by another path.
void
MessageHistorySuite::testShortAndLongNoncesTracked()
{
    const std::string short_nonce = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(3, 0x11));
    const std::string other_short = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(3, 0x12));
    const std::string long_nonce = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(17, 0x11));

    dqvn::MessageHistory history(8, 8);
    history.record("id-1", short_nonce);
    history.record("id-2", long_nonce);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), history.nonce_count());

    CPPUNIT_ASSERT_THROW(history.record("id-3", short_nonce),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_THROW(history.record("id-4", long_nonce),
                         dqvn::ProtocolException);

    // A different short nonce is a distinct entry, not a colliding one.
    CPPUNIT_ASSERT_NO_THROW(history.record("id-5", other_short));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), history.nonce_count());
}

// A nonce that does not decode is refused by validate_common() before it can
// reach the history.  If one arrives anyway, it is keyed by its raw text so a
// repeated malformed frame is still a duplicate.
void
MessageHistorySuite::testMalformedNonceTextTracked()
{
    dqvn::MessageHistory history(4, 4);
    history.record("id-1", "not base64!");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), history.nonce_count());
    CPPUNIT_ASSERT_THROW(history.record("id-2", "not base64!"),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), history.nonce_count());
}

// ---- Message: seenBy validation and TTL clamp -----------------------------

class MessageRelayValidationSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageRelayValidationSuite);
    CPPUNIT_TEST(testSeenByAbsentThrows);
    CPPUNIT_TEST(testSeenByNamesOtherPeerThrows);
    CPPUNIT_TEST(testSeenByNamesArrivingPeerPasses);
    CPPUNIT_TEST(testSeenBySkippedWithoutPeerId);
    CPPUNIT_TEST(testRememberAsSeenRecordsHistory);
    CPPUNIT_TEST(testRememberAsSeenRefusesRepeat);
    CPPUNIT_TEST(testRelayClampsOversizedTtl);
    CPPUNIT_TEST(testRelayLeavesTtlAtMaxAlone);
    CPPUNIT_TEST(testRelayWithoutMaxTtlDoesNotClamp);
    CPPUNIT_TEST(testRelayZeroTtlIsNeverRaised);
    CPPUNIT_TEST(testHasSeenReportsListedId);
    CPPUNIT_TEST(testRelayAppendsLocalIdUnconditionally);
    CPPUNIT_TEST(testHasSeenFlagsLoopedRelay);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSeenByAbsentThrows();
    void testSeenByNamesOtherPeerThrows();
    void testSeenByNamesArrivingPeerPasses();
    void testSeenBySkippedWithoutPeerId();
    void testRememberAsSeenRecordsHistory();
    void testRememberAsSeenRefusesRepeat();
    void testRelayClampsOversizedTtl();
    void testRelayLeavesTtlAtMaxAlone();
    void testRelayWithoutMaxTtlDoesNotClamp();
    void testRelayZeroTtlIsNeverRaised();
    void testHasSeenReportsListedId();
    void testRelayAppendsLocalIdUnconditionally();
    void testHasSeenFlagsLoopedRelay();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageRelayValidationSuite);

// A message whose seenBy was stripped must be refused: it cannot be attributed
// to the connection it arrived on.
void
MessageRelayValidationSuite::testSeenByAbsentThrows()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    dqvn::Message msg = make_message(state);
    msg.header_mutable().seenBy.clear();

    try {
        msg.validate_seenby("N_noderelay");
        CPPUNIT_FAIL("a message with an empty seenBy was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_SEENBY_INVALID, e.error());
        CPPUNIT_ASSERT_EQUAL(112, e.error_num());
    }
}

// A peer that strips its own id and presents another's must be refused.
void
MessageRelayValidationSuite::testSeenByNamesOtherPeerThrows()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    dqvn::Message msg = make_message(state);
    msg.header_mutable().seenBy.clear();
    msg.header_mutable().seenBy.push_back("N_nodeorigin");
    msg.header_mutable().seenBy.push_back("N_someotherhop");

    CPPUNIT_ASSERT_THROW(msg.validate_seenby("N_noderelay"),
                         dqvn::ProtocolException);
    CPPUNIT_ASSERT_THROW(msg.validate_without_signature("N_noderelay", 60, "N_noderelay"),
                         dqvn::ProtocolException);
}

// The last seenBy entry names the peer the message arrived from: accepted.
void
MessageRelayValidationSuite::testSeenByNamesArrivingPeerPasses()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    // A broadcast message starts at ttl 30, so it still has hops left after
    // prepare_for_relay() decrements it for this hop.
    dqvn::Message msg = make_broadcast_message(state);
    msg.prepare_for_relay("N_noderelay");

    CPPUNIT_ASSERT_EQUAL(std::string("N_noderelay"),
                         msg.header().seenBy.back());
    CPPUNIT_ASSERT_NO_THROW(msg.validate_seenby("N_noderelay"));
    CPPUNIT_ASSERT_NO_THROW(msg.validate_without_signature("N_noderelay", 60, "N_noderelay"));
}

// An empty received_from_id skips the check: a hello or a locally built message
// did not arrive over an established connection.
void
MessageRelayValidationSuite::testSeenBySkippedWithoutPeerId()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    dqvn::Message msg = make_message(state);
    msg.header_mutable().seenBy.clear();

    CPPUNIT_ASSERT_NO_THROW(msg.validate_without_signature("N_noderelay", 60));
}

// remember_as_seen records the message's id and nonce in the component's
// history, so a later repeat is refused.
void
MessageRelayValidationSuite::testRememberAsSeenRecordsHistory()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    dqvn::MessageHistory history(4, 4);

    const dqvn::Message msg = make_message(state);
    CPPUNIT_ASSERT(!msg.header().msgId.empty());
    CPPUNIT_ASSERT(!msg.header().nonce.empty());
    CPPUNIT_ASSERT_NO_THROW(msg.remember_as_seen(history));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), history.message_id_count());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), history.nonce_count());
}

void
MessageRelayValidationSuite::testRememberAsSeenRefusesRepeat()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    dqvn::MessageHistory history(4, 4);

    // The same frame seen twice: a duplicate message id.
    const dqvn::Message first = make_message(state);
    first.remember_as_seen(history);

    dqvn::Message duplicate = dqvn::Message::deserialize(first.serialize());
    try {
        duplicate.remember_as_seen(history);
        CPPUNIT_FAIL("a duplicate frame was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_MESSAGEID_INVALID, e.error());
    }

    // A fresh frame carrying an already-seen nonce: a replay.
    dqvn::Message replay = make_message(state);
    replay.header_mutable().nonce = first.header().nonce;
    try {
        replay.remember_as_seen(history);
        CPPUNIT_FAIL("a replayed nonce was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_NONCE_INVALID, e.error());
    }
}

// Subtask b's worked example: a node configured with a maximum TTL of 30 that
// receives ttl 99 relays the message with ttl 29.
void
MessageRelayValidationSuite::testRelayClampsOversizedTtl()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    dqvn::Message msg = make_message(state);
    msg.header_mutable().ttl = 99;

    // Validation deliberately accepts an oversized ttl: the message still has
    // to be handled, and the bound is applied when it is relayed.
    CPPUNIT_ASSERT_NO_THROW(msg.validate_without_signature("N_noderelay", 60));

    msg.prepare_for_relay("N_noderelay", 30);
    CPPUNIT_ASSERT_EQUAL(29, msg.header().ttl);
}

// A ttl at the maximum is not "over" it: it is only decremented for this hop.
void
MessageRelayValidationSuite::testRelayLeavesTtlAtMaxAlone()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    dqvn::Message msg = make_message(state);
    msg.header_mutable().ttl = 30;

    msg.prepare_for_relay("N_noderelay", 30);
    CPPUNIT_ASSERT_EQUAL(29, msg.header().ttl);

    dqvn::Message below = make_message(state);
    below.header_mutable().ttl = 5;
    below.prepare_for_relay("N_noderelay", 30);
    CPPUNIT_ASSERT_EQUAL(4, below.header().ttl);
}

// A max_ttl of 0 disables the clamp: the ttl is only decremented.
void
MessageRelayValidationSuite::testRelayWithoutMaxTtlDoesNotClamp()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    dqvn::Message msg = make_message(state);
    msg.header_mutable().ttl = 99;

    msg.prepare_for_relay("N_noderelay");
    CPPUNIT_ASSERT_EQUAL(98, msg.header().ttl);
}

// A message with no hops left must not be forwarded: the clamp never raises a
// zero ttl.
void
MessageRelayValidationSuite::testRelayZeroTtlIsNeverRaised()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    dqvn::Message msg = make_message(state);
    msg.header_mutable().ttl = 0;

    msg.prepare_for_relay("N_noderelay", 30);
    CPPUNIT_ASSERT_EQUAL(0, msg.header().ttl);
}

// has_seen() is a lookup on seenBy: the originator is there from construction,
// a node that has not handled the message is not.
void
MessageRelayValidationSuite::testHasSeenReportsListedId()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    dqvn::Message msg = make_message(state);

    CPPUNIT_ASSERT(msg.has_seen("N_nodeorigin"));
    CPPUNIT_ASSERT(!msg.has_seen("N_noderelay"));

    // An unrelated id that merely shares a prefix is not a match.
    CPPUNIT_ASSERT(!msg.has_seen("N_node"));

    msg.header_mutable().seenBy.clear();
    CPPUNIT_ASSERT(!msg.has_seen("N_nodeorigin"));
}

// prepare_for_relay() appends the local id every time, even when it is already
// present: the caller, not this method, is responsible for dropping a loop.
// Relaying the same node id twice therefore grows seenBy by two entries.
void
MessageRelayValidationSuite::testRelayAppendsLocalIdUnconditionally()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    dqvn::Message msg = make_broadcast_message(state);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), msg.header().seenBy.size());

    msg.prepare_for_relay("N_noderelay");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), msg.header().seenBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_noderelay"), msg.header().seenBy.back());

    // The same node id again: appended once more, not deduplicated.
    msg.prepare_for_relay("N_noderelay");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), msg.header().seenBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_noderelay"), msg.header().seenBy.back());
    CPPUNIT_ASSERT_EQUAL(std::string("N_noderelay"), msg.header().seenBy[1]);
}

// A message whose seenBy already names the node is a routing loop.  The relay
// handler checks has_seen() before prepare_for_relay() and drops it; this test
// exercises the check the handler performs on both the first and a repeat
// relay.
void
MessageRelayValidationSuite::testHasSeenFlagsLoopedRelay()
{
    const dqvn::ComponentState state = make_state("N_nodeorigin");
    dqvn::Message msg = make_broadcast_message(state);

    // The originator itself must never relay its own message back out.
    CPPUNIT_ASSERT(msg.has_seen("N_nodeorigin"));

    // A first relay from another node is not a loop.
    CPPUNIT_ASSERT(!msg.has_seen("N_noderelay"));
    msg.prepare_for_relay("N_noderelay");

    // The message returning to that node is a loop and must be dropped.
    CPPUNIT_ASSERT(msg.has_seen("N_noderelay"));
}
