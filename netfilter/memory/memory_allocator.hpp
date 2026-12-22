#pragma once

#include "memory_block.hpp"

#include <forward_list>
#include <memory>

namespace netfilter::memory {

class MemoryAllocator : public std::enable_shared_from_this<MemoryAllocator> {
    struct Block {
        Block *next_ptr;
    };

    using List = std::forward_list<std::unique_ptr<uint8_t[]>>;

    List   chains_;
    size_t block_size_;
    Block *block_ptr_ = nullptr;

  public:
    MemoryAllocator(size_t block_size);

    MemoryBlock allocate();
};

} // namespace netfilter::memory