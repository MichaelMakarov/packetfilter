#pragma once

#include "processor_config.hpp"

#include "netfilter/filter/connection_tracker.hpp"
#include "netfilter/filter/dissected_packet.hpp"
#include "netfilter/filter/flow_key.hpp"
#include "netfilter/memory/memory_allocator.hpp"
#include "netfilter/memory/memory_block.hpp"
#include "netfilter/strategy/sender_interface.hpp"
#include "netfilter/strategy/strategy_interface.hpp"

#include <memory>
#include <vector>

namespace netfilter::processor {

class PacketProcessor {
    ProcessorConfig                                           config_;
    memory::MemoryAllocator                                   allocator_;
    strategy::SenderInterface                                &sender_;
    filter::ConnectionTracker                                 tracker_;
    std::vector<std::unique_ptr<strategy::StrategyInterface>> strategies_;

    void handle_inbound(filter::DissectedPacket const &dissected);
    void handle_outbound(memory::MemoryBlock &&block, filter::DissectedPacket const &dissected);

    static filter::FlowKey make_flow_key(filter::DissectedPacket const &dissected, bool is_outbound) noexcept;

  public:
    PacketProcessor(ProcessorConfig config, memory::MemoryAllocator allocator, strategy::SenderInterface &sender);

    /**
     * @brief Process a single captured Layer 3 IP packet and transmit resulting packet(s) via sender.
     */
    void process(memory::MemoryBlock &&block, bool is_outbound);
};

} // namespace netfilter::processor
