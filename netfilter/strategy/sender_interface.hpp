#pragma once

#include "netfilter/memory/memory_block.hpp"

namespace netfilter::strategy {

class SenderInterface {
  public:
    virtual ~SenderInterface() = default;

    /**
     * @brief Transmit a single packet (takes ownership of the MemoryBlock).
     */
    virtual void send(memory::MemoryBlock &&block) = 0;
};

} // namespace netfilter::strategy
