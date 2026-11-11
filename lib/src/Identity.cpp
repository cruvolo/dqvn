// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Identity.h"

#include "Util.h"

namespace dqvn
{
    const char* const kNodeIdPrefix = "N_";
    const char* const kClientIdPrefix = "C_";

    namespace
    {
        // True for the characters an id body may hold.
        bool
        is_id_body_char(char c)
        {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9');
        }

        // True when `id` is `prefix` followed by a body of 1 to
        // kIdBodyMaxLength id-body characters.  The empty body is refused: an
        // id is "<prefix><body>", never the bare prefix, so a malformed id
        // cannot be filed under a namespace by naming only its namespace.
        bool
        has_id_prefix(const std::string& id, const std::string& prefix)
        {
            if (id.size() <= prefix.size())
                return false;
            if (id.compare(0, prefix.size(), prefix) != 0)
                return false;
            if (id.size() - prefix.size() > kIdBodyMaxLength)
                return false;
            for (std::size_t i = prefix.size(); i < id.size(); ++i) {
                if (!is_id_body_char(id[i]))
                    return false;
            }
            return true;
        }
    }

    std::string
    generate_node_id()
    {
        return std::string(kNodeIdPrefix)
            + random_alphanumeric(kIdBodyGeneratedLength);
    }

    std::string
    generate_client_id()
    {
        return std::string(kClientIdPrefix)
            + random_alphanumeric(kIdBodyGeneratedLength);
    }

    bool
    is_valid_node_id(const std::string& id)
    {
        return has_id_prefix(id, kNodeIdPrefix);
    }

    bool
    is_valid_client_id(const std::string& id)
    {
        return has_id_prefix(id, kClientIdPrefix);
    }

    bool
    is_valid_id(const std::string& id)
    {
        // The prefixes differ in their first character, so at most one of the
        // two can match; no id is in both namespaces.
        return is_valid_node_id(id) || is_valid_client_id(id);
    }

    std::optional<ConnectionType>
    identity_type(const std::string& id)
    {
        if (is_valid_node_id(id))
            return ConnectionType::node;
        if (is_valid_client_id(id))
            return ConnectionType::client;
        return std::nullopt;
    }
}
