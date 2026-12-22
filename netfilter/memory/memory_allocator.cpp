#include "memory_allocator.hpp"

#include <algorithm>
#include <forward_list>

namespace netfilter::memory {
namespace {

constexpr size_t k_chain_size = 128;

template <size_t size>
constexpr size_t align_by(size_t value) {
    return (value + size - 1) & ~(size - 1);
}

} // namespace

class MemoryAllocatorImpl : public std::enable_shared_from_this<MemoryAllocatorImpl> {
    struct Block {
        Block *next_ptr;
    };

    using List = std::forward_list<std::unique_ptr<uint8_t[]>>;

    List   chains_;
    size_t block_size_;
    Block *block_ptr_ = nullptr;

  public:
    MemoryAllocatorImpl(size_t block_size)
        : block_size_{align_by<sizeof(Block)>(std::max(sizeof(Block), block_size))} {
    }

    MemoryBlock allocate() {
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
};

MemoryAllocator::MemoryAllocator(size_t block_size)
    : allocator_impl_(std::make_shared<MemoryAllocatorImpl>(block_size)) {
}

MemoryAllocator::MemoryAllocator(MemoryAllocator &&) noexcept = default;
MemoryAllocator::MemoryAllocator(MemoryAllocator const &)     = default;
MemoryAllocator::~MemoryAllocator()                           = default;

MemoryAllocator &MemoryAllocator::operator=(MemoryAllocator const &)     = default;
MemoryAllocator &MemoryAllocator::operator=(MemoryAllocator &&) noexcept = default;

MemoryBlock MemoryAllocator::allocate() {
    return allocator_impl_->allocate();
}

} // namespace netfilter::memory