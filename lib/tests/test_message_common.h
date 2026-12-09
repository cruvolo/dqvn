// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Shared helpers for the dqvn::Message tests.
//
// These are unit tests for dqvn::Message and its payload classes
// (lib/src/Message.cpp), folded into libdqvn.so and run via `make test`
// (cppunit).  The suites are split by topic:
//
//   test_dqvn.cpp            wire format, payload round-trips, signing, and
//                            the header/payload validation rules
//   test_message_numeric.cpp the numeric JSON fields: type and range checks
//   test_message_shard.cpp   the shard fields of the two discovery messages
//
// This header holds what the suites have in common: building a signed
// ComponentState and a wire frame whose payload bytes are exactly the JSON
// given.

#ifndef DQVN_LIB_TEST_MESSAGE_COMMON_H
#define DQVN_LIB_TEST_MESSAGE_COMMON_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "ComponentState.h"
#include "Util.h"

#include "crypto/Ed25519KeyPair.h"
#include "crypto/Sha256.h"

#include <nlohmann/json.hpp>

namespace dqvn_test
{

// Build a ComponentState with a fresh Ed25519 keypair for signing tests.
inline dqvn::ComponentState
make_test_state(const std::string& id)
{
    dqvn::ComponentState cs(id);
    auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
    cs.set_keypair(kp);
    return cs;
}

// The test identity keypair, shared by the PEM and fingerprint helpers below so
// that the two always describe the same key.  A payload that carries both
// (a hello, a discovery entry, a callsign signing key) has its fingerprint
// recomputed from the key by validate(), so the halves must agree; generating
// the PEM and the fingerprint from separate keys would make every such payload
// invalid.  Generated once per test process; the key is never used to sign
// anything here.
inline const dqvn::crypto::Ed25519KeyPair&
test_identity_key()
{
    static const dqvn::crypto::Ed25519KeyPair key =
        dqvn::crypto::Ed25519KeyPair::generate();
    return key;
}

// A valid Ed25519 public-key PEM, for the payload fields that must carry one
// (a hello's publicKey).  The hello payload validators parse the field with the
// same loader the handshake uses, so a placeholder string such as "key" is
// refused.
inline const std::string&
test_public_key_pem()
{
    static const std::string pem = test_identity_key().public_key_pem();
    return pem;
}

// The wire fingerprint (KeyPair::fingerprint_wire()) of the key
// test_public_key_pem() returns, for the payload fields that must carry one:
// a hello's or discovery entry's publicKeyFingerprint, a qsoSubmission_v1 or qsl_v1
// `publicKeyFingerprint`, and a callsignSigningKey_v1's own field.  The
// validators parse the field, so a placeholder string such as "key" is refused,
// and for the payloads that also carry the key they recompute it and require a
// match.
inline const std::string&
test_public_key_fingerprint()
{
    static const std::string fingerprint = test_identity_key().fingerprint_wire();
    return fingerprint;
}

// Set the publicKey/publicKeyFingerprint pair on a payload that carries both
// (a hello, a discovery entry, a callsign signing key) from `key`.  validate()
// recomputes the fingerprint from the key and refuses a payload whose halves
// disagree, so a test that builds such a payload must set both from one key.
template <typename PayloadT>
inline void
set_public_key(PayloadT& payload, const dqvn::crypto::KeyPair& key)
{
    payload.publicKey = key.public_key_pem();
    payload.publicKeyFingerprint = key.fingerprint_wire();
}

// The id of the receiver the frame builders below address their messages to.
// A one-hop message must name the component that handles it, so the tests pass
// this id as the local id to the receive-side validators.  It is deliberately
// different from the sender ids the suites use, so src != dest.
inline const std::string&
test_receiver_id()
{
    static const std::string id = "N_receiver1";
    return id;
}

// A well-formed nodeHello_v1 networkParams object for the tests' "test"
// network: a name, the bucket geometry, and one hash profile covering the
// current year with that profile's algorithm parameters.  A nodeHello_v1 must
// carry all of those (protocol.md, "Node Hello"), so a frame that has to pass
// validation is built with this rather than with a bare {"name": "test"}.
inline nlohmann::json
test_network_params()
{
    nlohmann::json profile;
    profile["first_year"] = 0;
    profile["last_year"] = 2026;
    profile["algorithm"] = "argon2id";
    nlohmann::json params;
    params["version"] = "1.3";
    params["iterations"] = 2;
    params["memory_mib"] = 512;
    params["parallelism"] = 4;
    params["salt"] = "SALT_LTE_2026_D11lQMfGSF22fbAU";
    profile["params"] = params;

    nlohmann::json np;
    np["name"] = "test";
    np["bucketSize_min"] = 5;
    np["numBuckets"] = 3;
    np["hashProfiles"] = nlohmann::json::array({profile});
    return np;
}

// Build a wire-format frame whose payload is exactly `payload_json` (the bytes
// that travel, base64-encoded into header.payload) and whose signature is
// computed over those bytes with `state`'s key.  This stands in for a peer
// whose JSON serialization differs from this implementation's -- different key
// order, omitted optional fields, or added whitespace -- while signing
// correctly.  The signature covers the bytes given, so a correct verifier
// accepts the frame whatever the payload parses to.
inline std::string
make_signed_frame(const dqvn::ComponentState& state,
                  const std::string& msg_id,
                  const std::string& msg_type,
                  const std::string& payload_json,
                  const std::string& dest = test_receiver_id())
{
    const std::vector<uint8_t> payload_bytes =
        dqvn::Bytes::from_string(payload_json);
    const std::string payload_hash_b64 = dqvn::Base64::encode_urlsafe(
        dqvn::crypto::Sha256::hash(payload_bytes));
    const std::string nonce =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x5a));
    const int64_t issued_at = dqvn::now();

    nlohmann::json header;
    header["msgId"] = msg_id;
    header["msgType"] = msg_type;
    header["src"] = state.id();
    header["dest"] = dest;
    header["seenBy"] = {state.id()};
    header["issuedAt"] = issued_at;
    header["nonce"] = nonce;
    header["ttl"] = 1;
    header["payload"] = dqvn::Base64::encode_urlsafe(payload_bytes);

    const std::string sig_input =
        msg_id + "|" + msg_type + "|" + state.id() + "|" + dest + "|"
        + std::to_string(issued_at) + "|0|" + nonce + "|" + payload_hash_b64;
    header["signature"] = dqvn::Base64::encode_urlsafe(
        state.keypair()->sign(dqvn::Bytes::from_string(sig_input)));
    return header.dump() + "\n";
}

} // namespace dqvn_test

#endif // DQVN_LIB_TEST_MESSAGE_COMMON_H
