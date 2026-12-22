// fragment_strategy.hpp
#pragma once

#include "sender_interface.hpp"
#include "strategy_interface.hpp"

#include "netfilter/memory/memory_allocator.hpp"

#include <cstddef>

namespace netfilter::strategy {

class FragmentStrategy final : public StrategyInterface {
    memory::MemoryAllocator &allocator_;
    SenderInterface         &sender_;
    size_t                   fragments_count_;

  public:
    FragmentStrategy(memory::MemoryAllocator &allocator, SenderInterface &sender, size_t fragments_count) noexcept;

    void apply(PacketContext &ctx) const override;
};

} // namespace netfilter::strategy
