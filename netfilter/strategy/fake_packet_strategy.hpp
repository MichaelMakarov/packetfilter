// fake_packet_strategy.hpp
#pragma once

#include "sender_interface.hpp"
#include "strategy_interface.hpp"

#include "netfilter/memory/memory_allocator.hpp"

#include <cstddef>
#include <cstdint>

namespace netfilter::strategy {

class FakePacketStrategy final : public StrategyInterface {
    memory::MemoryAllocator &allocator_;
    SenderInterface         &sender_;
    size_t                   fake_count_;
    uint8_t                  default_ttl_;

  public:
    static inline constexpr uint8_t k_default_fallback_ttl = 3;

    FakePacketStrategy(memory::MemoryAllocator &allocator,
                       SenderInterface         &sender,
                       size_t                   fake_count,
                       uint8_t                  default_ttl = k_default_fallback_ttl) noexcept;

    void apply(PacketContext &ctx) const override;
};

} // namespace netfilter::strategy
