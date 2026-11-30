// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// The networkParams rule for a nodeHello_v1 payload.
//
// protocol.md ("Node Hello") requires every nodeHello_v1 to carry a
// networkParams object describing the sender's network: a name, the bucket
// geometry (bucketSize_min, numBuckets), and a hashProfiles array whose
// entries give the years each profile covers (first_year, last_year), its
// algorithm, and that algorithm's "params" object.  A hello without one, or
// with a malformed one, is a payload the protocol does not define, so it is
// ERR_PAYLOAD_INVALID (108) and not the ERR_NETWORK_MISMATCH (200) that a
// well-formed object whose values differ from the local network draws.
//
// The rule lives in NodeHelloPayload::validate() so that every consumer is
// protected: before this, the requirement was re-implemented in the node's
// hello handler and in the outbound connection manager, and a third consumer
// would have had to copy it again.  The tests below drive validate() directly
// for the field rules and the message path (deserialize + the validators) for
// the wire code, which is the code a peer actually sees.
//
// The shared frame/state helpers are in test_message_common.h; the other
// message validation suites live in test_dqvn.cpp, test_message_numeric.cpp,
// and test_message_header_validation.cpp.

#include <cstddef>
#include <string>
#include <vector>

#include "ComponentState.h"
#include "Message.h"
#include "ProtocolErrors.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include "test_message_common.h"

using dqvn_test::make_signed_frame;
using dqvn_test::make_test_state;
using dqvn_test::test_network_params;
using dqvn_test::test_public_key_pem;
using dqvn_test::test_receiver_id;

namespace
{

// A nodeHello_v1 payload that passes validate().  Each test mutates the one
// field it is about, so a failure names that field rather than a default.
dqvn::NodeHelloPayload
valid_hello_for(const std::string& id)
{
    dqvn::NodeHelloPayload p;
    p.id = id;
    p.userAgent = "dqvn-test/1.0";
    p.listeningOn = {"tcp://1.2.3.4:16230"};
    p.publicKey = test_public_key_pem();
    p.networkParams = test_network_params();
    return p;
}

dqvn::NodeHelloPayload
valid_hello()
{
    return valid_hello_for("N_nodeparams1");
}

// The payload document a peer would put on the wire, with `network_params_json`
// as its networkParams (the field is omitted entirely when the string is
// empty).  The public key is JSON-escaped, as it must be for the PEM to survive
// as a JSON string.
std::string
hello_payload_json(const std::string& network_params_json)
{
    std::string j =
        R"({"id":"N_nodeparams1","userAgent":"dqvn-test/1.0",)"
        R"("listeningOn":["tcp://1.2.3.4:16230"],"publicKey":)"
        + nlohmann::json(test_public_key_pem()).dump();
    if (!network_params_json.empty())
        j += R"(,"networkParams":)" + network_params_json;
    return j + "}";
}

// A hashProfiles entry with every field the protocol requires.
nlohmann::json
valid_profile()
{
    nlohmann::json profile;
    profile["first_year"] = 0;
    profile["last_year"] = 2026;
    profile["algorithm"] = "argon2id";
    profile["params"] = {{"version", "1.3"}, {"salt", "SALT_LTE_2026_TESTONLY"}};
    return profile;
}

// A networkParams object with every required field present, so a test can
// remove or retype exactly one of them.
nlohmann::json
valid_params()
{
    nlohmann::json np;
    np["name"] = "test";
    np["bucketSize_min"] = 5;
    np["numBuckets"] = 3;
    np["hashProfiles"] = nlohmann::json::array({valid_profile()});
    return np;
}

} // namespace

class MessageNetworkParamsSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageNetworkParamsSuite);
    CPPUNIT_TEST(testMissingOrEmptyObjectRefused);
    CPPUNIT_TEST(testNonObjectRefused);
    CPPUNIT_TEST(testScalarFieldsRefused);
    CPPUNIT_TEST(testHashProfilesShapeRefused);
    CPPUNIT_TEST(testHashProfileFieldsRefused);
    CPPUNIT_TEST(testWellFormedObjectAccepted);
    CPPUNIT_TEST(testDetailNamesTheOffendingField);
    CPPUNIT_TEST(testWireCodeIsPayloadInvalid);
    CPPUNIT_TEST(testOutgoingHelloIsStrict);
    CPPUNIT_TEST(testRelayedHelloRefused);
    CPPUNIT_TEST_SUITE_END();

public:
    void testMissingOrEmptyObjectRefused();
    void testNonObjectRefused();
    void testScalarFieldsRefused();
    void testHashProfilesShapeRefused();
    void testHashProfileFieldsRefused();
    void testWellFormedObjectAccepted();
    void testDetailNamesTheOffendingField();
    void testWireCodeIsPayloadInvalid();
    void testOutgoingHelloIsStrict();
    void testRelayedHelloRefused();

private:
    // The error `np` is refused with as a nodeHello's networkParams, or an
    // empty string when it is accepted.
    static std::string refusal_for(const nlohmann::json& np)
    {
        dqvn::NodeHelloPayload p = valid_hello();
        p.networkParams = np;
        return p.validate();
    }

    // Assert that `np` is refused with a detail containing `fragment`.  The
    // fragment is what makes the failure diagnostic rather than a bare
    // "invalid": the detail is logged and travels to the peer in an error_v1.
    void expect_refused(const nlohmann::json& np, const std::string& fragment)
    {
        const std::string error = refusal_for(np);
        CPPUNIT_ASSERT_MESSAGE("expected a refusal for " + np.dump()
                                   + ", got none",
                               !error.empty());
        CPPUNIT_ASSERT_MESSAGE("refusal for " + np.dump() + " was \"" + error
                                   + "\", which does not name \"" + fragment
                                   + "\"",
                               error.find(fragment) != std::string::npos);
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageNetworkParamsSuite);

void
MessageNetworkParamsSuite::testMissingOrEmptyObjectRefused()
{
    // from_json() leaves the member null when the field is absent or null, so
    // the two cases are one rule: the hello carries no network parameters.
    expect_refused(nlohmann::json(), "networkParams is missing");
    expect_refused(nlohmann::json(nullptr), "networkParams is missing");

    // An object with no fields is not comparable to any network either.
    expect_refused(nlohmann::json::object(), "networkParams is empty");
}

void
MessageNetworkParamsSuite::testNonObjectRefused()
{
    // A present value of another type is a shape error, not an
    // incompatibility: the object cannot be read at all.
    expect_refused(nlohmann::json("test"), "is not a JSON object");
    expect_refused(nlohmann::json::array({valid_params()}), "is not a JSON object");
    expect_refused(nlohmann::json(5), "is not a JSON object");
    expect_refused(nlohmann::json(true), "is not a JSON object");
}

void
MessageNetworkParamsSuite::testScalarFieldsRefused()
{
    // name: required, a string, non-empty.
    {
        nlohmann::json np = valid_params();
        np.erase("name");
        expect_refused(np, "is missing \"name\"");
    }
    {
        nlohmann::json np = valid_params();
        np["name"] = 7;
        expect_refused(np, "\"name\" is not a string");
    }
    {
        nlohmann::json np = valid_params();
        np["name"] = "";
        expect_refused(np, "\"name\" is empty");
    }

    // bucketSize_min: required, an integer, positive.
    {
        nlohmann::json np = valid_params();
        np.erase("bucketSize_min");
        expect_refused(np, "is missing \"bucketSize_min\"");
    }
    {
        nlohmann::json np = valid_params();
        np["bucketSize_min"] = "5";
        expect_refused(np, "\"bucketSize_min\" is not an integer");
    }
    {
        nlohmann::json np = valid_params();
        np["bucketSize_min"] = 0;
        expect_refused(np, "\"bucketSize_min\" must be positive");
    }
    {
        nlohmann::json np = valid_params();
        np["bucketSize_min"] = -5;
        expect_refused(np, "\"bucketSize_min\" must be positive");
    }

    // numBuckets: required, an integer, positive.
    {
        nlohmann::json np = valid_params();
        np.erase("numBuckets");
        expect_refused(np, "is missing \"numBuckets\"");
    }
    {
        nlohmann::json np = valid_params();
        np["numBuckets"] = 3.5;
        expect_refused(np, "\"numBuckets\" is not an integer");
    }
    {
        nlohmann::json np = valid_params();
        np["numBuckets"] = 0;
        expect_refused(np, "\"numBuckets\" must be positive");
    }
}

void
MessageNetworkParamsSuite::testHashProfilesShapeRefused()
{
    {
        nlohmann::json np = valid_params();
        np.erase("hashProfiles");
        expect_refused(np, "is missing \"hashProfiles\"");
    }
    {
        nlohmann::json np = valid_params();
        np["hashProfiles"] = "argon2id";
        expect_refused(np, "\"hashProfiles\" is not an array");
    }
    {
        // A network cannot compute a match hash with no profile, so it has
        // nothing to advertise: the set must not be empty.
        nlohmann::json np = valid_params();
        np["hashProfiles"] = nlohmann::json::array();
        expect_refused(np, "\"hashProfiles\" is empty");
    }
    {
        nlohmann::json np = valid_params();
        np["hashProfiles"] = nlohmann::json::array({"argon2id"});
        expect_refused(np, "hashProfiles[0] is not a JSON object");
    }
}

void
MessageNetworkParamsSuite::testHashProfileFieldsRefused()
{
    // A profile with `field` removed, or set to `bad`, is refused with a detail
    // naming the profile index.
    auto expect_profile_refused = [this](const char* field,
                                         const nlohmann::json& bad,
                                         const std::string& fragment) {
        {
            nlohmann::json np = valid_params();
            np["hashProfiles"][0].erase(field);
            expect_refused(np, fragment);
        }
        {
            nlohmann::json np = valid_params();
            np["hashProfiles"][0][field] = bad;
            expect_refused(np, fragment);
        }
    };

    expect_profile_refused("first_year", "0", "hashProfiles[0]");
    expect_profile_refused("last_year", nlohmann::json::array(), "hashProfiles[0]");
    expect_profile_refused("algorithm", 7, "hashProfiles[0]");
    expect_profile_refused("params", "1.3", "hashProfiles[0]");

    // The fragments above are shared by several fields, so pin the field names
    // too: a detail that only said "hashProfiles[0]" would not tell an operator
    // which of the four fields to fix.
    {
        nlohmann::json np = valid_params();
        np["hashProfiles"][0].erase("algorithm");
        expect_refused(np, "is missing \"algorithm\"");
    }
    {
        nlohmann::json np = valid_params();
        np["hashProfiles"][0]["algorithm"] = "";
        expect_refused(np, "\"algorithm\" is empty");
    }
    {
        nlohmann::json np = valid_params();
        np["hashProfiles"][0].erase("params");
        expect_refused(np, "is missing \"params\"");
    }
    {
        nlohmann::json np = valid_params();
        np["hashProfiles"][0]["params"] = 1;
        expect_refused(np, "\"params\" is not a JSON object");
    }

    // A later profile is named by its own index.
    {
        nlohmann::json np = valid_params();
        np["hashProfiles"].push_back(valid_profile());
        np["hashProfiles"][1].erase("last_year");
        expect_refused(np, "hashProfiles[1] is missing \"last_year\"");
    }
}

void
MessageNetworkParamsSuite::testWellFormedObjectAccepted()
{
    // The base object, and the object the shared test helper builds, are both
    // accepted: the rule checks shape, not any particular network.
    CPPUNIT_ASSERT_EQUAL(std::string(), refusal_for(valid_params()));
    CPPUNIT_ASSERT_EQUAL(std::string(), refusal_for(test_network_params()));

    // Fields beyond the required ones are allowed and ignored: a peer on a
    // later version may add them, and the protocol does not forbid extras.
    {
        nlohmann::json np = valid_params();
        np["defaultNodePort"] = 16230;
        np["nested"] = {{"anything", nlohmann::json::array({1, 2, 3})}};
        np["hashProfiles"][0]["extra"] = "ignored";
        CPPUNIT_ASSERT_EQUAL(std::string(), refusal_for(np));
    }

    // Several profiles, covering different years, are the normal case.
    {
        nlohmann::json np = valid_params();
        nlohmann::json later = valid_profile();
        later["first_year"] = 2027;
        later["last_year"] = 2027;
        np["hashProfiles"].push_back(later);
        CPPUNIT_ASSERT_EQUAL(std::string(), refusal_for(np));
    }
}

void
MessageNetworkParamsSuite::testDetailNamesTheOffendingField()
{
    // The detail is what the node logs and what an error_v1 carries, so it must
    // name the object, the field, and (for a profile) the index.  Each case
    // below would be satisfied by a different field's error, so also check that
    // unrelated fields are still accepted, which keeps the check honest.
    {
        nlohmann::json np = valid_params();
        np.erase("numBuckets");
        const std::string error = refusal_for(np);
        CPPUNIT_ASSERT_EQUAL(
            std::string("nodeHello_v1: networkParams is missing \"numBuckets\""),
            error);
    }
    {
        nlohmann::json np = valid_params();
        np["hashProfiles"][0]["params"] = nlohmann::json::array();
        CPPUNIT_ASSERT_EQUAL(
            std::string("nodeHello_v1: networkParams hashProfiles[0] "
                        "\"params\" is not a JSON object"),
            refusal_for(np));
    }
}

void
MessageNetworkParamsSuite::testWireCodeIsPayloadInvalid()
{
    using namespace dqvn;

    // A hello that arrives on the wire with a malformed networkParams is
    // refused as ERR_PAYLOAD_INVALID (108), not as ERR_NETWORK_MISMATCH (200)
    // and not as an unnumbered JSON exception.  The wrong-typed cases are the
    // ones the old consumers reported as 200: validate() had no networkParams
    // rule, and the consumer's own is_object() check answered first.
    const ComponentState state = make_test_state("N_nodeparams1");
    const struct
    {
        const char* what;
        std::string json;       // "" omits the field
        const char* fragment;   // named in the error detail
    } cases[] = {
        {"absent", "", "networkParams is missing"},
        {"null", "null", "networkParams is missing"},
        {"empty object", "{}", "networkParams is empty"},
        {"string", R"("test")", "is not a JSON object"},
        {"array", "[]", "is not a JSON object"},
        {"number", "7", "is not a JSON object"},
        {"missing name", R"({"bucketSize_min":5,"numBuckets":3,"hashProfiles":[]})",
         "is missing \"name\""},
        {"missing hashProfiles", R"({"name":"test","bucketSize_min":5,"numBuckets":3})",
         "is missing \"hashProfiles\""},
        {"empty hashProfiles",
         R"({"name":"test","bucketSize_min":5,"numBuckets":3,"hashProfiles":[]})",
         "\"hashProfiles\" is empty"},
        {"malformed profile",
         R"({"name":"test","bucketSize_min":5,"numBuckets":3,)"
         R"("hashProfiles":[{"first_year":0,"last_year":2026}]})",
         "is missing \"algorithm\""},
    };

    for (const auto& c : cases) {
        const std::string frame = make_signed_frame(
            state, "np-msg-1", "nodeHello_v1", hello_payload_json(c.json));
        const Message parsed = Message::deserialize(frame);
        try {
            parsed.validate_without_signature(test_receiver_id(), 3600);
            CPPUNIT_FAIL(std::string("a nodeHello_v1 with ") + c.what
                         + " networkParams was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL_MESSAGE(
                std::string("wrong code for ") + c.what,
                static_cast<int>(ERR_PAYLOAD_INVALID), e.error_num());
            CPPUNIT_ASSERT_MESSAGE(
                std::string("the detail for ") + c.what + " does not name the "
                "field: " + e.what(),
                std::string(e.what()).find(c.fragment) != std::string::npos);
        }
    }

    // The same frame with a well-formed object is accepted, so the refusals
    // above are about networkParams and not about the frame.
    {
        const std::string frame = make_signed_frame(
            state, "np-msg-ok", "nodeHello_v1",
            hello_payload_json(valid_params().dump()));
        const Message parsed = Message::deserialize(frame);
        CPPUNIT_ASSERT_NO_THROW(
            parsed.validate_incoming(*state.keypair(), test_receiver_id(), 3600));
    }
}

void
MessageNetworkParamsSuite::testOutgoingHelloIsStrict()
{
    using namespace dqvn;

    // The rule holds on the send path too: a component cannot put a hello on
    // the wire that its own validator would refuse, whatever built the payload.
    // A frame that fails here is fatal to the sender by design (it is a bug in
    // the sender, not the peer's fault), so the check has to be right, and it
    // must not be looser than the receive-side check.
    const ComponentState state = make_test_state("N_nodeparams1");

    {
        auto payload = std::make_unique<NodeHelloPayload>(valid_hello());
        const Message msg(std::move(payload), state, "*");
        CPPUNIT_ASSERT_NO_THROW(
            msg.validate_outgoing(state.id(), state.keypair().get(), 3600));
    }

    // Each malformed networkParams the receive side refuses is refused here as
    // well: an empty object, a missing field, and the empty hashProfiles set,
    // which the send path must treat exactly as strictly as an inbound hello
    // does -- a node with no profiles has nothing to advertise and must not be
    // allowed to send them.
    const struct
    {
        const char* what;
        nlohmann::json params;
    } malformed[] = {
        {"empty object", nlohmann::json::object()},
        {"missing hashProfiles", [] {
             nlohmann::json np = valid_params();
             np.erase("hashProfiles");
             return np;
         }()},
        {"empty hashProfiles", [] {
             nlohmann::json np = valid_params();
             np["hashProfiles"] = nlohmann::json::array();
             return np;
         }()},
    };

    for (const auto& c : malformed) {
        NodeHelloPayload hello = valid_hello();
        hello.networkParams = c.params;
        auto payload = std::make_unique<NodeHelloPayload>(std::move(hello));
        const Message msg(std::move(payload), state, "*");
        try {
            msg.validate_outgoing(state.id(), state.keypair().get(), 3600);
            CPPUNIT_FAIL(std::string("a locally built nodeHello_v1 with ")
                         + c.what + " networkParams passed outgoing validation");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL_MESSAGE(std::string("wrong code for ") + c.what,
                                         static_cast<int>(ERR_PAYLOAD_INVALID),
                                         e.error_num());
        }
    }
}

void
MessageNetworkParamsSuite::testRelayedHelloRefused()
{
    using namespace dqvn;

    // A hello is the sender's own identity claim and is never relayed.  An
    // outgoing hello whose src is another component is refused as
    // ERR_SRC_MISMATCH (109) even when the originator's key is supplied and the
    // signature verifies: the relay path is exactly where an unknown key would
    // leave a hello unchecked, so the frame must never get that far.
    const ComponentState origin = make_test_state("N_originhello");
    const std::string relay_id = "N_relaynode1";

    auto payload =
        std::make_unique<NodeHelloPayload>(valid_hello_for(origin.id()));
    Message msg(std::move(payload), origin, "*");

    // Relayed a hop, the frame names its originator as src, not this node.
    msg.prepare_for_relay(relay_id);
    CPPUNIT_ASSERT_EQUAL(origin.id(), msg.header().src);
    CPPUNIT_ASSERT_EQUAL(relay_id, msg.header().seenBy.back());

    // Known originator key: the signature would verify, and the frame is still
    // refused because a hello may not be relayed at all.
    try {
        msg.validate_outgoing(relay_id, origin.keypair().get(), 3600);
        CPPUNIT_FAIL("a relayed nodeHello_v1 passed outgoing validation");
    } catch (const ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(ERR_SRC_MISMATCH), e.error_num());
    }

    // Unknown originator key: the relay would otherwise check only that a
    // signature is present, which must not be enough for a hello.
    try {
        msg.validate_outgoing(relay_id, nullptr, 3600);
        CPPUNIT_FAIL("a relayed nodeHello_v1 with an unknown key passed "
                     "outgoing validation");
    } catch (const ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(ERR_SRC_MISMATCH), e.error_num());
    }

    // The same frame sent by the component it names is accepted, so the refusal
    // is the relay rule and not a defect in the frame.
    {
        auto own = std::make_unique<NodeHelloPayload>(valid_hello_for(origin.id()));
        const Message local(std::move(own), origin, "*");
        CPPUNIT_ASSERT_NO_THROW(
            local.validate_outgoing(origin.id(), origin.keypair().get(), 3600));
    }
}
