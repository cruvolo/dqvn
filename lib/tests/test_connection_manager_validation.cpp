// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// Validation of the messages that arrive on an established connection: who
// signed them, and what the manager does when the signature is not the
// originator's.

#include "test_connection_manager_common.h"

#include <array>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_ocm_test;

class OutboundValidationSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundValidationSuite);
    CPPUNIT_TEST(testSrcMismatchRejected);
    CPPUNIT_TEST(testRelayedMessageVerifiedAgainstOriginatorKey);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSrcMismatchRejected();
    void testRelayedMessageVerifiedAgainstOriginatorKey();
};

CPPUNIT_TEST_SUITE_REGISTRATION(OutboundValidationSuite);

void
OutboundValidationSuite::testSrcMismatchRejected()
{
    using namespace dqvn;

    // The connecting manager verifies an established message with the key the
    // peer presented in its hello, and the signature covers src, so a message
    // claiming another originator would otherwise be accepted as that
    // identity.  It must be refused with ERR_SRC_MISMATCH instead.
    LoopbackListener listener;

    ComponentState server_state = make_state("mismatch-server-id");

    std::atomic<int> error_num(-1);

    JoiningThread server_thread(
        [&listener, &server_state, &error_num]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, server_state))
                return;

            // A ping signed with this connection's key but claiming a
            // different originator.
            ComponentState impostor("some-other-id");
            impostor.set_keypair(server_state.keypair());
            auto ping = std::make_unique<PingPayload>();
            ping->id = 5;
            Message msg(std::move(ping), impostor);
            boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
            if (ec)
                return;

            // The manager must answer with error_v1 / ERR_SRC_MISMATCH
            // rather than a pong.
            boost::asio::streambuf buf;
            boost::asio::read_until(sock, buf, '\n', ec);
            if (ec)
                return;
            std::istream is(&buf);
            std::string line;
            std::getline(is, line);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            try {
                const Message resp = Message::deserialize(line);
                if (resp.header().msgType == "error_v1") {
                    const auto& err =
                        static_cast<const ErrorPayload&>(resp.payload());
                    error_num.store(err.errorNum);
                }
            } catch (...) {
                // error_num stays -1
            }
            // Returning closes the socket, which lets the manager's read
            // loop end and io.run() return.
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-src-mismatch-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("test-client-id");

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-src-mismatch-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();

    server_thread.join();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a message claiming another src must be refused with ERR_SRC_MISMATCH",
        29, error_num.load());

    mgr->stop();
    listener.acceptor().close();
}

// A node-to-node link carries messages relayed from a third party, signed by
// their originator rather than by the relaying peer.  Such a message is
// verified with the originator's own key when it is known; when it is not, it
// cannot be verified at all and is accepted on the strength of the relaying
// peer, which is assumed to have verified it before forwarding.
void
OutboundValidationSuite::testRelayedMessageVerifiedAgainstOriginatorKey()
{
    using namespace dqvn;

    LoopbackListener listener;

    // The peer on the wire, and the originator of the relayed messages.
    ComponentState relay_state = make_state("relay-node");
    ComponentState originator_state = make_state("originator-node-id");
    ComponentState impostor_state = make_state("impostor-node-id");

    // [0] unknown originator; [1] known originator, good signature; [2] known
    // originator, another key's signature.
    std::array<int, 3> reply_error_num{{-1, -1, -1}};

    JoiningThread server_thread(
        [&listener, &relay_state, &originator_state, &impostor_state,
         &reply_error_num]()
        {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, relay_state))
                return;

            auto relay_and_read = [&](const std::string& src,
                                      const std::shared_ptr<crypto::KeyPair>& kp,
                                      std::size_t slot)
            {
                ComponentState origin(src);
                origin.set_keypair(kp);
                auto err = std::make_unique<ErrorPayload>();
                err->origin = src;
                err->errorNum = 1;
                err->errorMsg = "relayed";
                // error_v1 is source-routed, so it is relayable and not
                // one-hop, exactly like a broadcast message in that respect.
                Message msg(std::move(err), origin);
                boost::asio::write(sock, boost::asio::buffer(msg.serialize()),
                                   ec);
                if (ec)
                    return;

                boost::asio::streambuf buf;
                boost::asio::read_until(sock, buf, '\n', ec);
                if (ec)
                    return;
                std::istream is(&buf);
                std::string line;
                std::getline(is, line);
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                try {
                    const Message resp = Message::deserialize(line);
                    if (resp.header().msgType == "error_v1") {
                        const auto& e =
                            static_cast<const ErrorPayload&>(resp.payload());
                        reply_error_num[slot] = e.errorNum;
                    }
                } catch (...) {
                    // slot keeps -1
                }
            };

            // A refused message closes the connection, so that case runs
            // last.
            relay_and_read("never-seen-node-id", impostor_state.keypair(), 0);
            relay_and_read(originator_state.id(), originator_state.keypair(),
                           1);
            relay_and_read(originator_state.id(), impostor_state.keypair(), 2);
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-relay-verify-test");
    scratch.cache().add("test", listener.peer());

    // The originator's key is in the peer cache (an identity-only record), so
    // the manager can verify a message relayed from it.
    CPPUNIT_ASSERT(scratch.cache().add_identity(
        "test", "originator-node-id",
        originator_state.keypair()->public_key_pem()));

    ComponentState state = make_state("test-client-id");

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // ConnectionType::node: this manager dials as a node, and the peer answers
    // with a nodeHello, so the link is node-to-node and relayable.
    mgr->start(state,
               ConnectionType::node,
               "dqvn-ocm-relay-verify-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();
    server_thread.join();

    // The relayed message reached the manager's dispatch, which answers an
    // unhandled type with ERR_UNKNOWN_MSG_TYPE: that is the proof it passed
    // validation.  ERR_SIGNATURE_MISMATCH means it was refused instead.
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a relayed message from an unknown originator cannot be verified and "
        "should be accepted",
        static_cast<int>(ERR_UNKNOWN_MSG_TYPE), reply_error_num[0]);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a relayed message signed by its known originator should verify",
        static_cast<int>(ERR_UNKNOWN_MSG_TYPE), reply_error_num[1]);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a relayed message signed by anyone but its originator must be refused",
        static_cast<int>(ERR_SIGNATURE_MISMATCH), reply_error_num[2]);

    mgr->stop();
    listener.acceptor().close();
}
