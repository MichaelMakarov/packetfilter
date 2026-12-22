#include "memory_allocator.hpp"

namespace netfilter::memory {
namespace {

constexpr size_t k_chain_size = 128;

template <size_t size>
constexpr size_t align_by(size_t value) {
    return (value + size - 1) & ~(size - 1);
}

} // namespace

MemoryAllocator::MemoryAllocator(size_t block_size)
    : block_size_{align_by<sizeof(Block)>(std::max(sizeof(Block), block_size))} {
}

MemoryBlock MemoryAllocator::allocate() {
    if (block_ptr_ == nullptr) {
        auto &chain          = chains_.emplace_front(std::make_unique<uint8_t[]>(block_size_ * k_chain_size));
        block_ptr_           = reinterpret_cast<Block *>(chain.get());
        block_ptr_->next_ptr = nullptr;
        for (size_t i = 1; i < k_chain_size; ++i) {
            auto block_p         = block_ptr_;
            block_ptr_           = reinterpret_cast<Block *>(chain.get() + i * block_size_);
            block_ptr_->next_ptr = block_p;
        }
    }

    auto this_ref = shared_from_this();
    auto block    = MemoryBlock(reinterpret_cast<uint8_t *>(block_ptr_), block_size_, [this_ref](uint8_t *buffer_p) {
        auto block_p         = reinterpret_cast<Block *>(buffer_p);
        block_p->next_ptr    = this_ref->block_ptr_;
        this_ref->block_ptr_ = block_p;
    });
    block_ptr_    = block_ptr_->next_ptr;

    return block;
}

} // namespace netfilter::memory