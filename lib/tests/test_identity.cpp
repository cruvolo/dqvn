// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only
//
// The component id namespaces: "N_" names a node, "C_" a client, and nothing
// else is a valid id.  These tests pin the grammar (prefix, bounded body,
// alphanumeric only, exact case), what the generators produce, and the
// classification every id-keyed lookup dispatches on.

#include <cppunit/extensions/HelperMacros.h>

#include <Identity.h>

#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// IdentitySuite: id grammar, generation, and classification
// ---------------------------------------------------------------------------

class IdentitySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(IdentitySuite);
    CPPUNIT_TEST(testPrefixes);
    CPPUNIT_TEST(testGeneratedIdsAreValidAndInTheirNamespace);
    CPPUNIT_TEST(testGeneratedIdsAreAlphanumericAndBounded);
    CPPUNIT_TEST(testGeneratedIdsDiffer);
    CPPUNIT_TEST(testEmptyAndBarePrefixRefused);
    CPPUNIT_TEST(testWrongNamespaceRefused);
    CPPUNIT_TEST(testCaseIsExact);
    CPPUNIT_TEST(testWrongFirstCharacterRefused);
    CPPUNIT_TEST(testBodyCharactersRestricted);
    CPPUNIT_TEST(testBodyLengthBounded);
    CPPUNIT_TEST(testIdentityType);
    CPPUNIT_TEST_SUITE_END();

public:
    void testPrefixes();
    void testGeneratedIdsAreValidAndInTheirNamespace();
    void testGeneratedIdsAreAlphanumericAndBounded();
    void testGeneratedIdsDiffer();
    void testEmptyAndBarePrefixRefused();
    void testWrongNamespaceRefused();
    void testCaseIsExact();
    void testWrongFirstCharacterRefused();
    void testBodyCharactersRestricted();
    void testBodyLengthBounded();
    void testIdentityType();
};

CPPUNIT_TEST_SUITE_REGISTRATION(IdentitySuite);

void
IdentitySuite::testPrefixes()
{
    CPPUNIT_ASSERT_EQUAL(std::string("N_"), std::string(dqvn::kNodeIdPrefix));
    CPPUNIT_ASSERT_EQUAL(std::string("C_"), std::string(dqvn::kClientIdPrefix));
    // The prefixes must not be prefixes of each other, or an id could be
    // valid in both namespaces.
    CPPUNIT_ASSERT(std::string(dqvn::kNodeIdPrefix)
                   != std::string(dqvn::kClientIdPrefix));
}

void
IdentitySuite::testGeneratedIdsAreValidAndInTheirNamespace()
{
    for (int i = 0; i < 64; ++i) {
        const std::string node = dqvn::generate_node_id();
        const std::string client = dqvn::generate_client_id();

        CPPUNIT_ASSERT(dqvn::is_valid_node_id(node));
        CPPUNIT_ASSERT(dqvn::is_valid_id(node));
        CPPUNIT_ASSERT(!dqvn::is_valid_client_id(node));

        CPPUNIT_ASSERT(dqvn::is_valid_client_id(client));
        CPPUNIT_ASSERT(dqvn::is_valid_id(client));
        CPPUNIT_ASSERT(!dqvn::is_valid_node_id(client));
    }
}

void
IdentitySuite::testGeneratedIdsAreAlphanumericAndBounded()
{
    const std::string node = dqvn::generate_node_id();
    const std::size_t prefix_len = std::string(dqvn::kNodeIdPrefix).size();

    CPPUNIT_ASSERT_EQUAL(prefix_len + dqvn::kIdBodyGeneratedLength, node.size());
    CPPUNIT_ASSERT(node.size() <= prefix_len + dqvn::kIdBodyMaxLength);
    for (std::size_t i = prefix_len; i < node.size(); ++i) {
        const char c = node[i];
        const bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                        || (c >= '0' && c <= '9');
        CPPUNIT_ASSERT_MESSAGE(std::string("body char: ") + c, alnum);
    }
}

void
IdentitySuite::testGeneratedIdsDiffer()
{
    // Two ids generated back to back must not collide: 62^15 bodies.
    const std::string a = dqvn::generate_client_id();
    const std::string b = dqvn::generate_client_id();
    const std::string c = dqvn::generate_node_id();
    CPPUNIT_ASSERT(a != b);
    CPPUNIT_ASSERT(a != c);
    CPPUNIT_ASSERT(b != c);
}

void
IdentitySuite::testEmptyAndBarePrefixRefused()
{
    CPPUNIT_ASSERT(!dqvn::is_valid_id(""));
    CPPUNIT_ASSERT(!dqvn::is_valid_node_id(""));
    CPPUNIT_ASSERT(!dqvn::is_valid_client_id(""));

    // The bare prefix names a namespace, not a component in it.
    CPPUNIT_ASSERT(!dqvn::is_valid_node_id("N_"));
    CPPUNIT_ASSERT(!dqvn::is_valid_client_id("C_"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("N_"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("C_"));
}

void
IdentitySuite::testWrongNamespaceRefused()
{
    // The reported bug in one line: a node id is not a client id.
    CPPUNIT_ASSERT(!dqvn::is_valid_client_id("N_a1b2c3"));
    CPPUNIT_ASSERT(!dqvn::is_valid_node_id("C_a1b2c3"));
}

void
IdentitySuite::testCaseIsExact()
{
    // One spelling per namespace: the lowercase forms are not ids.
    CPPUNIT_ASSERT(!dqvn::is_valid_node_id("n_a1b2c3"));
    CPPUNIT_ASSERT(!dqvn::is_valid_client_id("c_a1b2c3"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("n_a1b2c3"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("c_a1b2c3"));
}

void
IdentitySuite::testWrongFirstCharacterRefused()
{
    CPPUNIT_ASSERT(!dqvn::is_valid_id("X_a1b2c3"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("_a1b2c3"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("a1b2c3"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("test-node-id"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("test-client-id"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("n1"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("c1"));
}

void
IdentitySuite::testBodyCharactersRestricted()
{
    // A separating underscore is part of the prefix, not the body: "N_a_b"
    // and "N_" + "a-b" are not ids, and neither is a body with a space, a
    // dot, or a non-ASCII byte.
    CPPUNIT_ASSERT(!dqvn::is_valid_id("N_a_b"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("N_a-b"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("N_a b"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("C_a.b"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("C_a/b"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id(std::string("C_a") + "\xC3\xA9"));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("C_a\nb"));

    // Every alphanumeric body character is accepted, at both ends of the
    // ranges.
    CPPUNIT_ASSERT(dqvn::is_valid_id("N_a"));
    CPPUNIT_ASSERT(dqvn::is_valid_id("N_Z"));
    CPPUNIT_ASSERT(dqvn::is_valid_id("N_0"));
    CPPUNIT_ASSERT(dqvn::is_valid_id("N_9"));
    CPPUNIT_ASSERT(dqvn::is_valid_id("N_aZ09"));
}

void
IdentitySuite::testBodyLengthBounded()
{
    const std::string one(dqvn::kIdBodyMaxLength, 'a');
    const std::string two(dqvn::kIdBodyMaxLength + 1, 'a');

    CPPUNIT_ASSERT(dqvn::is_valid_id("N_" + one));
    CPPUNIT_ASSERT(dqvn::is_valid_client_id("C_" + one));
    // One character over the bound is not an id, in either namespace: this is
    // what keeps an id from being an unbounded string.
    CPPUNIT_ASSERT(!dqvn::is_valid_id("N_" + two));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("C_" + two));
    CPPUNIT_ASSERT(!dqvn::is_valid_id("N_" + std::string(4096, 'a')));
}

void
IdentitySuite::testIdentityType()
{
    CPPUNIT_ASSERT(dqvn::identity_type("N_a1b2c3")
                   == dqvn::ConnectionType::node);
    CPPUNIT_ASSERT(dqvn::identity_type("C_a1b2c3")
                   == dqvn::ConnectionType::client);

    // Everything that is not a valid id has no type: callers must not fall
    // back to a guessed kind.
    CPPUNIT_ASSERT(!dqvn::identity_type("").has_value());
    CPPUNIT_ASSERT(!dqvn::identity_type("n_a1b2c3").has_value());
    CPPUNIT_ASSERT(!dqvn::identity_type("c_a1b2c3").has_value());
    CPPUNIT_ASSERT(!dqvn::identity_type("N_").has_value());
    CPPUNIT_ASSERT(!dqvn::identity_type("test-node-id").has_value());
    CPPUNIT_ASSERT(!dqvn::identity_type("node").has_value());
}
