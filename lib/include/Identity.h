// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_IDENTITY_H
#define DQVN_IDENTITY_H

#include "ComponentState.h"

#include <cstddef>
#include <optional>
#include <string>

namespace dqvn
{
    // Component ids are namespaced by the kind of component they name: a
    // node's id begins with "N_", a client's with "C_", and the rest of the id
    // is alphanumeric.  The two namespaces are disjoint by construction, so an
    // id says what may claim it.  This is what keeps a client from presenting
    // a node's id (or a node a client's id) and having it filed in the other
    // kind's cache -- the id spaces are separate because the caches are, and
    // the prefix is what makes them separate.
    //
    // The prefix is uppercase and the comparison is exact: "N_" names a node
    // and "n_" names nothing at all, so there is one spelling per namespace.
    extern const char* const kNodeIdPrefix;
    extern const char* const kClientIdPrefix;

    // Longest body allowed after the prefix.  Bounded, not fixed: the
    // generator produces a fixed length, but an operator-assigned id (a
    // readable or vanity id set in the config) may be shorter.  The bound is
    // what stops an id from being an arbitrarily long string used as a JSON
    // field, a map key, or a log line.
    constexpr std::size_t kIdBodyMaxLength = 32;

    // The body length the generators produce: 62^15 id bodies per namespace.
    constexpr std::size_t kIdBodyGeneratedLength = 15;

    // A fresh id: the prefix followed by kIdBodyGeneratedLength random
    // alphanumeric characters (the first is a letter).
    std::string generate_node_id();
    std::string generate_client_id();

    // True when `id` is a valid id in that namespace: the prefix followed by
    // 1 to kIdBodyMaxLength characters from [A-Za-z0-9].  An empty id, an id
    // in the other namespace, a wrong or missing prefix, an over-long body,
    // and any non-alphanumeric character in the body are all false.
    bool is_valid_node_id(const std::string& id);
    bool is_valid_client_id(const std::string& id);

    // True when `id` is valid in either namespace: the check for a field that
    // may name either kind of component (a message's src or dest, a
    // sourceRoute entry, a seenBy entry).
    bool is_valid_id(const std::string& id);

    // What kind of component `id` names, or std::nullopt when it is not a
    // valid id at all.  This is the dispatch for every id-keyed lookup: a
    // client id is looked up in the client identity store and nowhere else,
    // and a node id in the peer store and nowhere else, so an entry filed
    // under an id of the wrong kind can never be reached.
    std::optional<ConnectionType> identity_type(const std::string& id);
}

#endif // DQVN_IDENTITY_H
