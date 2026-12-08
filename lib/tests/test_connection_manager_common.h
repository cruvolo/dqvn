// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Shared helpers for the dqvn::OutboundConnectionManager tests.
//
// These are unit tests for OutboundConnectionManager
// (lib/src/OutboundConnectionManager.cpp), folded into libdqvn.so and run via
// `make test` (cppunit).  Every suite drives the manager against a fake peer: a
// loopback listener on a second thread that plays the far side of the
// handshake with an identity of its own.
//
// This header holds what the suites have in common -- the listener, the thread
// the fake peer runs on, the peer identity it presents, the scratch peer cache
// the manager reads its candidates from, and the hello the peer sends.  The
// suites themselves are split by topic:
//
//   test_connection_manager_connect.cpp     dialing and the connect timers
//   test_connection_manager_handshake.cpp   the hello exchange and the identity
//                                           rules the manager enforces on it
//   test_connection_manager_session.cpp     the established connection
//   test_connection_manager_validation.cpp  inbound message checks
//   test_connection_manager_discovery.cpp   peer discovery
//   test_connection_manager_selection.cpp   choosing peers, retries, backoff

#ifndef DQVN_LIB_TEST_CONNECTION_MANAGER_COMMON_H
#define DQVN_LIB_TEST_CONNECTION_MANAGER_COMMON_H

#include <atomic>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <boost/core/null_deleter.hpp>
#include <boost/log/core/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>

#include <Base64.h>
#include <Bytes.h>
#include <Util.h>
#include <OutboundConnectionManager.h>
#include <Log.h>
#include <Message.h>
#include <ProtocolErrors.h>

#include <crypto/Ed25519KeyPair.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>

#include "test_support.h"
#include "test_message_common.h"

namespace dqvn_ocm_test
{
    // A well-formed nodeHello_v1 networkParams object for the tests' "test"
    // network.  A nodeHello_v1 must carry one (protocol.md, "Node Hello"), so
    // both the fake peer's hello and the object the manager under test is
    // started with are built from this rather than from a bare {"name": "test"};
    // the manager validates its own outgoing hello too, and a partial object is
    // refused as a payload error.
    inline nlohmann::json test_network_params()
    {
        return dqvn_test::test_network_params();
    }

    // The wire fingerprint of the public-key PEM `pem`, or an empty string when
    // the PEM cannot be loaded.  A hello's validator recomputes the fingerprint
    // from the key and refuses a payload whose two halves disagree, so a test
    // that publishes a real key must publish that key's fingerprint too.  A PEM
    // that cannot be loaded is refused for the key before the fingerprint is
    // examined, so the empty placeholder is enough for those cases.
    inline std::string fingerprint_of(const std::string& pem)
    {
        try {
            return dqvn::crypto::KeyPair::load_public_key_pem(pem)->fingerprint_wire();
        } catch (const std::exception&) {
            return std::string();
        }
    }

    // A thread that joins on destruction.
    //
    // Several tests drive a fake peer on a second thread and join it at the
    // end.  If an assertion fails first, the test body unwinds with that
    // thread still joinable, and std::thread's destructor calls
    // std::terminate -- which aborts the whole test binary and hides the
    // failure that caused the unwind.  Joining in the destructor reports the
    // failure instead.
    class JoiningThread
    {
    public:
        template <typename F>
        explicit JoiningThread(F&& body)
            : thread_(std::forward<F>(body))
        {
        }

        ~JoiningThread()
        {
            if (thread_.joinable())
                thread_.join();
        }

        void join()
        {
            if (thread_.joinable())
                thread_.join();
        }

        JoiningThread(const JoiningThread&) = delete;
        JoiningThread& operator=(const JoiningThread&) = delete;

    private:
        std::thread thread_;
    };

    // A loopback listener on an ephemeral port, together with the io_context
    // the fake peer accepts on.  Binding an ephemeral port keeps the tests from
    // colliding with a node listening on one of the default ports.
    class LoopbackListener
    {
    public:
        LoopbackListener();

        // Tag selecting the low-port constructor below.
        struct LowPort {};

        // A listener bound below the ephemeral port range, so it sorts before a
        // listener on an ephemeral port.  PeerSelection dials the lowest
        // (address, port) candidate first, so a test that needs one peer tried
        // before another (a peer that fails the handshake, say) binds that peer
        // here and the peers it must be tried before with the default
        // constructor.  A low port another process holds is skipped, and the
        // listener stays below the range the kernel hands out.
        LoopbackListener(LowPort);

        boost::asio::io_context& io() { return io_; }
        boost::asio::ip::tcp::acceptor& acceptor() { return acceptor_; }

        // The port the listener bound.
        uint16_t port() const { return port_; }

        // The listening address as a hello's listeningOn list spells it.
        std::string address() const;

        // The listener as a peer cache entry.
        dqvn::Peer peer() const;

    private:
        // Leaked on purpose: Windows IOCP timer teardown can fault; see dqvn_test::io_context_for_test().
        boost::asio::io_context& io_ = dqvn_test::io_context_for_test();
        boost::asio::ip::tcp::acceptor acceptor_;
        uint16_t port_ = 0;
    };

    // A loopback port with nothing listening on it: bound so the kernel picks
    // a free port, then closed, so a connection attempt to it is refused.  The
    // manager still records the attempt against the peer, so the failure shows
    // up in the peer cache.
    uint16_t unused_loopback_port();

    // Accept a connection, giving up after `timeout_ms` and returning false.
    // The fake peers in these tests call it from their own thread: a test whose
    // assertion can fail before its cleanup runs must not leave that thread --
    // and so the join at the end of the test -- blocked forever waiting for a
    // connection that a regression means will never come.
    bool accept_with_deadline(boost::asio::ip::tcp::acceptor& acceptor,
                              boost::asio::ip::tcp::socket& sock,
                              int timeout_ms);

    // Wait for `flag` to be set, or `timeout_ms` to elapse.  The same
    // reasoning: a fake peer that holds a connection open until the test is
    // done sets the flag in the test's cleanup, which a failed assertion
    // unwinds past.  Returns the flag's value, so a caller can assert that the
    // wait actually succeeded rather than silently proceeding after a timeout.
    bool wait_for_flag(const std::atomic<bool>& flag, int timeout_ms);

    // Runs a connection test's teardown on every path.
    //
    // A failed assertion thrown out of io.run() unwinds the test body and
    // skips the cleanup statements at its end.  The manager is then never
    // stopped (so its socket stays open), the acceptors stay open, and a
    // fake-server thread blocked on the connection waits forever, which turns
    // a reportable failure into a hung test binary.  This guard records those
    // resources and releases them when it goes out of scope, including during
    // unwinding.  Add each resource once; repeating an action is harmless.
    // Declare the guard after the JoiningThread that drives the fake peer and
    // after the manager's shared_ptr: the guard holds a raw pointer to the
    // manager, so it must run while the manager is alive and before the join.
    class ConnectionTestGuard
    {
    public:
        ConnectionTestGuard() = default;
        ~ConnectionTestGuard();

        ConnectionTestGuard(const ConnectionTestGuard&) = delete;
        ConnectionTestGuard& operator=(const ConnectionTestGuard&) = delete;

        // Stop `mgr`, close `acceptor`, or set `release` when the guard goes
        // out of scope.
        void add(dqvn::OutboundConnectionManager& mgr);
        void add(boost::asio::ip::tcp::acceptor& acceptor);
        void add(std::atomic<bool>& release);

    private:
        std::vector<dqvn::OutboundConnectionManager*> managers_;
        std::vector<boost::asio::ip::tcp::acceptor*> acceptors_;
        std::vector<std::atomic<bool>*> releases_;
    };

    // A peer cache in a scratch directory under the system temp directory,
    // removed when the object goes out of scope.  The PeerCache constructor
    // writes a default configuration when the file does not exist, so the
    // tests point it at a scratch path rather than the real user config.
    class ScratchPeerCache
    {
    public:
        // `name` distinguishes one test's directory from another's.
        explicit ScratchPeerCache(const std::string& name);
        ScratchPeerCache(const ScratchPeerCache&) = delete;
        ScratchPeerCache& operator=(const ScratchPeerCache&) = delete;

        dqvn::PeerCache& cache() { return cache_; }

    private:
        dqvn_test::TempDir dir_;
        dqvn::PeerCache cache_;
    };

    // A component identity with a freshly generated Ed25519 keypair, which the
    // manager needs to sign the hello it sends.
    dqvn::ComponentState make_state(const std::string& id);

    // Send a nodeHello_v1 over `sock` for `state`: the fake peer's side of the
    // handshake.  Returns false when the write failed.  The caller supplies the
    // state so that anything it sends afterwards (a goodbye_v1, say) is signed
    // by the same key the manager learned from this hello.
    bool send_hello(boost::asio::ip::tcp::socket& sock,
                    dqvn::ComponentState& state,
                    const std::string& user_agent,
                    const std::vector<std::string>& listening_on);

    // send_hello with the shared test agent and address, followed by reading
    // the connecting manager's hello reply.  Returns true when the exchange
    // completed.  When `peer_id` is not null it receives the id the connecting
    // component named in its hello, which a reply the peer must address (a
    // one-hop message such as ping_v1 or goodbye_v1) needs as its dest.
    bool serve_hello(boost::asio::ip::tcp::socket& sock,
                     dqvn::ComponentState& state,
                     std::string* peer_id = nullptr);

    // Captures log records into a buffer for the lifetime of the object, so a
    // test can assert on what the manager logged.  The sink is installed on
    // construction and removed on destruction, which also covers the unwind
    // from a failed assertion.
    class LogCapture
    {
    public:
        // Capture records at `min_severity` and above.
        explicit LogCapture(dqvn::Severity min_severity);
        ~LogCapture();

        LogCapture(const LogCapture&) = delete;
        LogCapture& operator=(const LogCapture&) = delete;

        // Everything captured so far.
        std::string text() const { return buffer_.str(); }

    private:
        // Declared first so it outlives the sink that writes to it.
        std::ostringstream buffer_;
        boost::shared_ptr<boost::log::sinks::synchronous_sink<
            boost::log::sinks::text_ostream_backend>> sink_;
    };
}

#endif // DQVN_LIB_TEST_CONNECTION_MANAGER_COMMON_H
