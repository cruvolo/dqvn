// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

// Shared harness for the client's black-box test binaries.
//
// Each suite spawns the built client binary (DQVN_CLIENT_BIN) in a throwaway
// config home, captures its stdout, stderr and exit code, and checks the
// result.  The helpers here are the ones more than one test source needs: the
// temp homes and config files, the run helpers, the callsign key store's
// layout inside a config home, the test network's configuration, and the fake
// node that completes a handshake so a test can read what the client sends.
// They live in a header rather than in one test source because
// test_client.cpp (the command-line surface) and test_client_submit.cpp (the
// submission and key-publication path) both drive the same client.
//
// Everything here is a test-only convenience and is deliberately permissive: a
// helper reports "nothing arrived" by returning an empty string rather than
// throwing, so a test can assert on what was not sent.

#ifndef DQVN_TEST_CLIENT_COMMON_H
#define DQVN_TEST_CLIENT_COMMON_H

#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include "test_support.h"

#include <CallsignKeyStore.h>
#include <Message.h>
#include <Platform.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>
#include <nlohmann/json.hpp>

namespace dqvn_client_test
{
    // The result of running a command (exit code plus captured stdout/stderr)
    // from the shared test-support library.
    using dqvn_test::CommandResult;

    // Run the client binary with DQVN_CONFIG_HOME isolated to a throwaway
    // directory, so a test can observe what the client writes (or does not
    // write) to its config home without touching the real one.
    inline CommandResult
    run_client_in_config_home(const std::string& config_home,
                              const std::vector<std::string>& args)
    {
        std::vector<std::string> argv;
        argv.push_back(DQVN_CLIENT_BIN);
        argv.insert(argv.end(), args.begin(), args.end());
        const std::map<std::string, std::string> env = {
            {"DQVN_CONFIG_HOME", config_home}};
        return dqvn_test::run_command(argv, 30000, env);
    }

    inline bool
    contains(const std::string& haystack, const std::string& needle)
    {
        return haystack.find(needle) != std::string::npos;
    }

    // Read the whole of `path`, or "" if it does not exist.
    inline std::string
    read_file(const std::string& path)
    {
        std::ifstream in(path, std::ios::binary);
        if (!in)
            return "";
        std::ostringstream contents;
        contents << in.rdbuf();
        return contents.str();
    }

    // The callsign key store directory inside a config home: what the client
    // resolves client.callsignKeyDir to ("%%CONFIGDIR%%/callsignKeys") when it
    // runs with DQVN_CONFIG_HOME set to `home`.
    inline std::filesystem::path
    key_store_dir(const std::string& home)
    {
        return std::filesystem::path(home) / "callsignKeys";
    }

    // Store `keypair` as the callsign signing key for `callsign` in `home`'s key
    // store, written the way the store itself writes one: a PKCS#8 private key
    // PEM, owner-only through the platform's atomic write.  A test that needs
    // the command to sign with a fixed key -- a golden value, a two-sided
    // match, two runs compared with each other -- seeds the key this way.
    inline void
    seed_callsign_key(const std::string& home, const std::string& callsign,
                      const dqvn::crypto::Ed25519KeyPair& keypair)
    {
        const std::string name = dqvn::CallsignKeyStore::key_file_name(callsign);
        dqvn::Platform::instance().write_file_atomic(
            (key_store_dir(home) / name).string(), keypair.private_key_pem());
    }

    // A throwaway config home that already holds a callsign signing key for
    // `callsign`, so a run of the client in it signs with that key rather than
    // generating one.
    class TempKeyHome
    {
    public:
        TempKeyHome(const std::string& callsign,
                    const dqvn::crypto::Ed25519KeyPair& keypair)
            : dir_("dqvn-client-test-home-")
        {
            seed_callsign_key(path(), callsign, keypair);
        }

        TempKeyHome(const TempKeyHome&) = delete;
        TempKeyHome& operator=(const TempKeyHome&) = delete;

        std::string path() const { return dir_.path().string(); }

    private:
        dqvn_test::TempDir dir_;
    };

    // A throwaway configuration file with the given contents; removed on
    // destruction.  Every test runs the client against its own config home (see
    // TempConfigHome), so this is the file a --config option points at, not a
    // stand-in for a real one.
    class TempConfigFile
    {
    public:
        explicit TempConfigFile(const std::string& contents)
        {
            static unsigned int counter = 0;
            path_ = std::filesystem::temp_directory_path() /
                    ("dqvn-client-test-config-"
                     + std::to_string(dqvn_test::process_id()) + "-"
                     + std::to_string(counter++) + ".json");
            std::ofstream out(path_);
            if (!out)
                throw std::runtime_error("TempConfigFile: cannot open " + path_.string());
            out << contents;
            out.close();
        }

        ~TempConfigFile()
        {
            std::error_code ec;
            std::filesystem::remove(path_, ec);
        }

        TempConfigFile(const TempConfigFile&) = delete;
        TempConfigFile& operator=(const TempConfigFile&) = delete;

        std::string path() const { return path_.string(); }

    private:
        std::filesystem::path path_;
    };

    // A throwaway config home directory: the client under test resolves its
    // config home here instead of the real one.  TempDir gives a unique
    // directory and removes it on destruction.
    class TempConfigHome
    {
    public:
        TempConfigHome()
            : dir_("dqvn-client-test-home-")
        {
        }

        TempConfigHome(const TempConfigHome&) = delete;
        TempConfigHome& operator=(const TempConfigHome&) = delete;

        std::string path() const { return dir_.path().string(); }

    private:
        dqvn_test::TempDir dir_;
    };

    // Run the client binary (DQVN_CLIENT_BIN) with the given arguments in a
    // private config home, so a test never reads or writes the operator's real
    // configuration directory.  A fresh home per call also lets two users run
    // the suite on one host without stepping on each other.
    inline CommandResult
    run_client(const std::vector<std::string>& args)
    {
        const TempConfigHome home;
        return run_client_in_config_home(home.path(), args);
    }

    // The standard 2026 ratchet salt, the one the shipped default config's
    // "test" network carries, so a config file using it and the build's own
    // default config (the one a run without --config uses, written into its
    // fresh config home on first run) produce the same hashes for the same
    // bucket geometry.
    inline constexpr const char* kStandardSalt2026 = "SALT_LTE_2026_OsF28YVFuHHpraRI";

    // Detuned Argon2 costs for the custom test-network configuration.  The
    // tests exercise the submission protocol and the matching hashes, not the
    // production cost; the library's known-vector test pins the shipped
    // parameters.  A profile's parameters must match between the client's
    // config and the fake node's hello, so they are shared here.
    inline constexpr int kTestHashIterations = 1;
    inline constexpr int kTestHashMemoryMib = 32;
    inline constexpr int kTestHashParallelism = 1;

    // A minimal configuration file whose "test" network entry has the given
    // bucket geometry and 2026 profile salt.  The RFC 7396 merge in Config keeps
    // every other default (logDir, IRC, client keys); only the "networks" array
    // is replaced wholesale, so the entry must carry its own defaultNodePort.
    //
    // `client_json` is the value of the "client" member, merged in the same way,
    // for a test that needs a client setting to differ from its default ("" for
    // none).
    inline std::string
    network_config(int bucket_size_min, int num_buckets, const std::string& salt2026,
                   const std::string& client_json = "")
    {
        std::string s;
        s += "{\n";
        s += "  \"network\": \"test\",\n";
        if (!client_json.empty())
            s += "  \"client\": " + client_json + ",\n";
        s += "  \"networks\": [\n";
        s += "    {\n";
        s += "      \"name\": \"test\",\n";
        s += "      \"defaultNodePort\": 16230,\n";
        s += "      \"bucketSize_min\": " + std::to_string(bucket_size_min) + ",\n";
        s += "      \"numBuckets\": " + std::to_string(num_buckets) + ",\n";
        s += "      \"hashProfiles\": [\n";
        s += "        { \"first_year\": 0, \"last_year\": 2026, \"algorithm\": \"argon2id\",\n";
        s += "          \"params\": { \"version\": \"1.3\", \"iterations\": "
             + std::to_string(kTestHashIterations) + ", \"memory_mib\": "
             + std::to_string(kTestHashMemoryMib) + ",\n";
        s += "                       \"parallelism\": "
             + std::to_string(kTestHashParallelism) + ", \"salt\": \"" + salt2026 + "\" } }\n";
        s += "      ]\n";
        s += "    }\n";
        s += "  ]\n";
        s += "}\n";
        return s;
    }

    // Point a client's peer cache at a fake node listening on `port`, so the
    // command reaches it instead of the network's real seeds.  `config_home` is
    // a config home directory (TempConfigHome::path() or TempKeyHome::path()).
    inline void
    seed_loopback_peer(const std::string& config_home, uint16_t port,
                       const std::string& network_name = "test")
    {
        std::filesystem::create_directories(config_home);
        std::ofstream cache(config_home + "/peer-cache.json");
        cache << "{ \"" << network_name
              << "\": [ { \"address\": \"127.0.0.1\", \"port\": "
              << port << " } ] }\n";
    }

    // -----------------------------------------------------------------
    // The fake node
    // -----------------------------------------------------------------

    // Read frames from the client until one of type `msg_type` arrives, and
    // return that frame verbatim ("" when the read times out or the client
    // closes first).  A frame that does not parse is skipped: the point is the
    // frame under test, not the ones before it.
    inline std::string
    read_until_frame(dqvn_test::TcpListener& listener,
                     const std::string& msg_type,
                     int timeout_ms = 5000)
    {
        for (int i = 0; i < 8; ++i) {
            const std::optional<std::string> line =
                listener.try_recv_line(timeout_ms);
            if (!line)
                break;
            try {
                const dqvn::Message m = dqvn::Message::deserialize(*line);
                if (m.header().msgType == msg_type)
                    return *line;
            } catch (...) {
                // Ignore a frame that does not parse.
            }
        }
        return "";
    }

    // Read every frame the client sends until it closes the connection (or
    // `max_frames` have arrived, or the read times out), in arrival order.  A
    // client that ends a run with a goodbye and a close hands over the whole of
    // what it sent, which is what a test wants to assert on: the frames, their
    // order, and what came after them.  A short result means the client sent
    // less than the caller expected.
    inline std::vector<std::string>
    read_frames_until_close(dqvn_test::TcpListener& listener,
                            std::size_t max_frames = 16,
                            int timeout_ms = 5000)
    {
        std::vector<std::string> frames;
        while (frames.size() < max_frames) {
            const std::optional<std::string> line = listener.try_recv_line(timeout_ms);
            if (!line)
                break;
            frames.push_back(*line);
        }
        return frames;
    }

    // The frames of one message type, in arrival order.  A frame that does not
    // parse is skipped: the point is the frames under test, not the ones before
    // them.
    inline std::vector<std::string>
    frames_of_type(const std::vector<std::string>& frames, const std::string& msg_type)
    {
        std::vector<std::string> matching;
        for (const std::string& frame : frames) {
            try {
                if (dqvn::Message::deserialize(frame).header().msgType == msg_type)
                    matching.push_back(frame);
            } catch (...) {
                // Ignore a frame that does not parse.
            }
        }
        return matching;
    }

    // The node side of a client handshake.  `state` is the fake node's
    // ComponentState, which the caller keeps so it can sign further messages to
    // the client; `node_key` is its identity key.
    //
    // greet_client() sends the nodeHello_v1 whose network parameters match the
    // ones this client's configuration advertises (network_config()'s test
    // network: 5-minute buckets, three of them, the standard 2026 salt), so the
    // client's handshake accepts it, and returns the clientHello_v1 frame the
    // client answers with, verbatim.  An empty string means the client did not
    // greet within the timeout, which a test reports as such.  `user_agent`
    // and `comment` override the hello's descriptive fields when a test needs
    // to observe what the client logs for them.
    inline std::string
    greet_client(dqvn_test::TcpListener& listener,
                 dqvn::ComponentState& state,
                 uint16_t node_port,
                 const dqvn::crypto::Ed25519KeyPair& node_key,
                 const std::string& network_name = "test",
                 const std::string& user_agent = "fake-node",
                 const std::string& comment = "")
    {
        using namespace dqvn;

        if (!listener.accept_one(10000))
            return "";

        state.set_keypair(std::make_shared<crypto::Ed25519KeyPair>(node_key));
        auto nh = std::make_unique<NodeHelloPayload>();
        nh->id = state.id();
        nh->userAgent = user_agent;
        nh->comment = comment;
        nh->publicKey = node_key.public_key_pem();
        nh->publicKeyFingerprint = node_key.fingerprint_wire();
        nh->listeningOn.push_back("127.0.0.1:" + std::to_string(node_port));
        nh->networkParams = nlohmann::json::object();
        nh->networkParams["name"] = network_name;
        nh->networkParams["bucketSize_min"] = 5;
        nh->networkParams["numBuckets"] = 3;
        // A nodeHello_v1 must carry at least one hash profile, and the client
        // compares it with its own network, so this is network_config()'s 2026
        // profile: a peer with an empty set is refused as a bad payload.
        nlohmann::json profile;
        profile["first_year"] = 0;
        profile["last_year"] = 2026;
        profile["algorithm"] = "argon2id";
        profile["params"] = {{"version", "1.3"},
                             {"iterations", kTestHashIterations},
                             {"memory_mib", kTestHashMemoryMib},
                             {"parallelism", kTestHashParallelism},
                             {"salt", kStandardSalt2026}};
        nh->networkParams["hashProfiles"] = nlohmann::json::array({profile});

        Message hello(std::move(nh), state, "*", dqvn::now() + 30);
        listener.send_all(hello.serialize());

        return read_until_frame(listener, "clientHello_v1");
    }

}

#endif // DQVN_TEST_CLIENT_COMMON_H
