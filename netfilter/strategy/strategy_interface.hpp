#pragma once

#include "packet_context.hpp"

namespace netfilter::strategy {

class StrategyInterface {
  public:
    virtual ~StrategyInterface() = default;

    /**
     * @brief Transform or emit packets for the given context.
     */
    virtual void apply(PacketContext &ctx) const = 0;
};

} // namespace netfilter::strategy
