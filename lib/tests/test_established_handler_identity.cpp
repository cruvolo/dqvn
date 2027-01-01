// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Identity-algorithm gate tests for dqvn::EstablishedMessageHandler: the
// established-state receive pipeline shares one implementation between the
// node listener (PeerConnection) and the dialing side
// (OutboundConnectionManager), and both identity gates inside it (the peer key
// the hello established and the resolved key of a relayed originator) must
// accept P-384 and refuse RSA with a diagnostic naming P-384.
//
// The handler needs no socket or event loop; the tests drive it directly with
// recorded callbacks, as test_established_handler.cpp does for the rest of the
// pipeline.  This file keeps the gate tests separate so both test sources stay
// within the 2000-line convention.

#include <Base64.h>
#include <EstablishedMessageHandler.h>
#include <Identity.h>
#include <KeepaliveController.h>
#include <Message.h>
#include <ProtocolErrors.h>

#include <crypto/KeyPair.h>
#include <crypto/P384KeyPair.h>
#include <crypto/RsaKeyPair.h>

#include <cppunit/extensions/HelperMacros.h>

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace
{
    using dqvn::ComponentState;
    using dqvn::ConnectionKind;
    using dqvn::EstablishedMessageHandler;
    using dqvn::FrameDisposition;
    using dqvn::Message;

    struct SentError
    {
        std::string in_response_to;
        int error_num = 0;
        std::string error_msg;
    };

    struct Harness
    {
        ComponentState state;
        std::string peer_id;
        dqvn::KeepaliveController keepalive{0, 0, 0};
        std::vector<SentError> errors;
        std::vector<std::string> goodbyes;
        std::vector<std::string> relayed_srcs;
        std::vector<std::string> delivered_types;
        std::unique_ptr<EstablishedMessageHandler> handler;

        Harness(const std::string& local_id, const std::string& peer_id_)
            : state(local_id),
              peer_id(peer_id_)
        {
            state.set_keypair(std::make_shared<dqvn::crypto::P384KeyPair>(
                dqvn::crypto::P384KeyPair::generate()));
            state.set_message_history_limits(256, 256);
        }

        void start(std::shared_ptr<const dqvn::crypto::KeyPair> peer_key,
                   EstablishedMessageHandler::KeyResolver resolver)
        {
            EstablishedMessageHandler::Callbacks callbacks;
            callbacks.key_resolver = std::move(resolver);
            callbacks.relay = [this](const Message& msg) {
                relayed_srcs.push_back(msg.header().src);
            };
            callbacks.forward = [](const std::string&, const Message&) {
                return true;
            };
            callbacks.send_message = [](const Message&) {};
            callbacks.send_error = [this](const std::string& in_response_to,
                                          int error_num,
                                          const std::string& error_msg) {
                errors.push_back({in_response_to, error_num, error_msg});
            };
            callbacks.send_goodbye = [this](const std::string& reason,
                                            bool,
                                            const std::string&) {
                goodbyes.push_back(reason);
            };
            const ConnectionKind kind = dqvn::connection_kind(
                *dqvn::identity_type(state.id()),
                *dqvn::identity_type(peer_id));
            handler = std::make_unique<EstablishedMessageHandler>(
                state,
                "test connection",
                peer_id,
                std::move(peer_key),
                kind,
                60,
                30,
                keepalive,
                std::move(callbacks));
            handler->set_application_message_handler(
                [this](const Message& msg) {
                    delivered_types.push_back(msg.header().msgType);
                });
        }
    };

    std::string
    wire(const Message& msg)
    {
        std::string frame = msg.serialize();
        if (!frame.empty() && frame.back() == '\n')
            frame.pop_back();
        return frame;
    }

    std::shared_ptr<const dqvn::crypto::KeyPair>
    rsa_public_key()
    {
        static const std::shared_ptr<const dqvn::crypto::KeyPair> key =
            std::make_shared<dqvn::crypto::RsaKeyPair>(
                dqvn::crypto::RsaKeyPair::generate(2048));
        return key;
    }

    std::shared_ptr<const dqvn::crypto::KeyPair>
    p384_public_key(const std::shared_ptr<const dqvn::crypto::KeyPair>& key)
    {
        std::unique_ptr<dqvn::crypto::KeyPair> loaded =
            dqvn::crypto::KeyPair::load_public_key_pem(key->public_key_pem());
        return std::shared_ptr<const dqvn::crypto::KeyPair>(std::move(loaded));
    }
}

class EstablishedIdentityGateSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(EstablishedIdentityGateSuite);
    CPPUNIT_TEST(testPeerKeyMustBeP384);
    CPPUNIT_TEST(testRelayedOriginatorKeyMustBeP384);
    CPPUNIT_TEST_SUITE_END();

public:
    void testPeerKeyMustBeP384();
    void testRelayedOriginatorKeyMustBeP384();
};

CPPUNIT_TEST_SUITE_REGISTRATION(EstablishedIdentityGateSuite);

void
EstablishedIdentityGateSuite::testPeerKeyMustBeP384()
{
    const std::string local_id = "N_localtestnode";
    const std::string peer_id = "C_peertestclient";

    // A control run with the P-384 peer key: a valid ping frame is accepted.
    {
        ComponentState peer_state(peer_id);
        peer_state.set_keypair(std::make_shared<dqvn::crypto::P384KeyPair>(
            dqvn::crypto::P384KeyPair::generate()));
        Harness harness(local_id, peer_id);
        harness.start(
            p384_public_key(peer_state.keypair()),
            EstablishedMessageHandler::KeyResolver());

        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 1;
        const Message msg(std::move(ping), peer_state, local_id);
        CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open,
                             harness.handler->handle_frame(wire(msg)));
        CPPUNIT_ASSERT(harness.errors.empty());
        CPPUNIT_ASSERT(harness.goodbyes.empty());
    }

    // With an RSA peer key the identity gate refuses the frame before any
    // signature check, reports ERR_INTERNAL naming P-384 and RSA, and keeps
    // the link open.
    ComponentState peer_state(peer_id);
    peer_state.set_keypair(std::make_shared<dqvn::crypto::P384KeyPair>(
        dqvn::crypto::P384KeyPair::generate()));
    Harness harness(local_id, peer_id);
    harness.start(rsa_public_key(),
                  EstablishedMessageHandler::KeyResolver());

    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 2;
    const Message msg(std::move(ping), peer_state, local_id);
    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open,
                         harness.handler->handle_frame(wire(msg)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), harness.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_INTERNAL),
                         harness.errors[0].error_num);
    CPPUNIT_ASSERT_MESSAGE("the refusal must name P-384: "
                               + harness.errors[0].error_msg,
                           harness.errors[0].error_msg.find(
                               "P-384 is the only identity algorithm")
                               != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the refusal must name the RSA key: "
                               + harness.errors[0].error_msg,
                           harness.errors[0].error_msg.find("rsa")
                               != std::string::npos);
    CPPUNIT_ASSERT(harness.goodbyes.empty());
}

void
EstablishedIdentityGateSuite::testRelayedOriginatorKeyMustBeP384()
{
    const std::string local_id = "N_localtestnode";
    const std::string peer_id = "N_peertestnode";
    const std::string originator_id = "N_origintestnode";

    ComponentState peer_state(peer_id);
    peer_state.set_keypair(std::make_shared<dqvn::crypto::P384KeyPair>(
        dqvn::crypto::P384KeyPair::generate()));
    ComponentState originator_state(originator_id);
    originator_state.set_keypair(std::make_shared<dqvn::crypto::P384KeyPair>(
        dqvn::crypto::P384KeyPair::generate()));
    const std::shared_ptr<const dqvn::crypto::KeyPair> originator_p384 =
        p384_public_key(originator_state.keypair());

    // Build one relayed broadcast from the originator through the node peer.
    auto make_relayed_frame = [&originator_state, &peer_id]() {
        auto payload = std::make_unique<dqvn::CallsignSigningKeyPayload>(
            dqvn::CallsignSigningKeyPayload::from_keypair(
                *originator_state.keypair()));
        Message msg(std::move(payload), originator_state);
        msg.prepare_for_relay(peer_id);
        return wire(msg);
    };

    // Control run: the resolver returns the originator's P-384 key.
    {
        Harness harness(local_id, peer_id);
        harness.start(
            p384_public_key(peer_state.keypair()),
            [&originator_id, &originator_p384](
                const std::string& id)
                -> std::shared_ptr<const dqvn::crypto::KeyPair> {
                return id == originator_id ? originator_p384 : nullptr;
            });
        CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open,
                             harness.handler->handle_frame(make_relayed_frame()));
        CPPUNIT_ASSERT(harness.errors.empty());
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                             harness.relayed_srcs.size());
        CPPUNIT_ASSERT_EQUAL(originator_id, harness.relayed_srcs[0]);
    }

    // With an RSA originator key the gate refuses the relayed frame with an
    // ERR_INTERNAL diagnostic naming P-384 and RSA, and does not relay it on.
    Harness harness(local_id, peer_id);
    const std::shared_ptr<const dqvn::crypto::KeyPair> rsa = rsa_public_key();
    harness.start(
        p384_public_key(peer_state.keypair()),
        [&originator_id, &rsa](const std::string& id)
            -> std::shared_ptr<const dqvn::crypto::KeyPair> {
            return id == originator_id ? rsa : nullptr;
        });
    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open,
                         harness.handler->handle_frame(make_relayed_frame()));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), harness.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_INTERNAL),
                         harness.errors[0].error_num);
    CPPUNIT_ASSERT_MESSAGE("the refusal must name P-384: "
                               + harness.errors[0].error_msg,
                           harness.errors[0].error_msg.find(
                               "P-384 is the only identity algorithm")
                               != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the refusal must name the RSA key: "
                               + harness.errors[0].error_msg,
                           harness.errors[0].error_msg.find("rsa")
                               != std::string::npos);
    CPPUNIT_ASSERT(harness.relayed_srcs.empty());
    CPPUNIT_ASSERT(harness.goodbyes.empty());
}