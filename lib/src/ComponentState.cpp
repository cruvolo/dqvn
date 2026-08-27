// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "ComponentState.h"

namespace dqvn
{

ComponentState::ComponentState(std::string id)
    : id_(std::move(id))
{
}

const std::string& ComponentState::id() const
{
    return id_;
}

void ComponentState::set_id(const std::string& id)
{
    id_ = id;
}

const std::shared_ptr<crypto::KeyPair>& ComponentState::keypair() const
{
    return keypair_;
}

void ComponentState::set_keypair(std::shared_ptr<crypto::KeyPair> kp)
{
    keypair_ = std::move(kp);
}

std::vector<Connection>& ComponentState::connections()
{
    return connections_;
}

const std::vector<Connection>& ComponentState::connections() const
{
    return connections_;
}

const std::string& ComponentState::comment() const
{
    return comment_;
}

void ComponentState::set_comment(const std::string& comment)
{
    comment_ = comment;
}

const std::string& ComponentState::network() const
{
    return network_;
}

void ComponentState::set_network(const std::string& network)
{
    network_ = network;
}

} // namespace dqvn