// http_mutate_strategy.hpp
#pragma once

#include "strategy_interface.hpp"

namespace netfilter::strategy {

class HttpMutateStrategy final : public StrategyInterface {
  public:
    void apply(PacketContext &ctx) const override;
};

} // namespace netfilter::strategy
