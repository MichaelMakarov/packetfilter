#pragma once

#include "memory_block.hpp"

#include <memory>

namespace netfilter::memory {

class MemoryAllocator {
    std::shared_ptr<class MemoryAllocatorImpl> allocator_impl_;

  public:
    explicit MemoryAllocator(size_t block_size);

    MemoryAllocator(MemoryAllocator const &);
    MemoryAllocator(MemoryAllocator &&) noexcept;
    ~MemoryAllocator();

    MemoryAllocator &operator=(MemoryAllocator const &);
    MemoryAllocator &operator=(MemoryAllocator &&) noexcept;

    MemoryBlock allocate();
};

} // namespace netfilter::memory