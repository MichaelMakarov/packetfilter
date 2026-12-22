#include "memory_block.hpp"

#include <format>
#include <stdexcept>
#include <utility>

namespace netfilter::memory {

MemoryBlock::MemoryBlock(uint8_t *ptr, size_t size, Deleter deleter)
    : data_ptr_{ptr}
    , tail_ptr_{ptr != nullptr ? ptr + size : nullptr}
    , deleter_{std::move(deleter)} {
    if (ptr == nullptr && size > 0) [[unlikely]] {
        throw std::invalid_argument(std::format("Cannot create memory block with nullptr and size={}", size));
    }
}

MemoryBlock::MemoryBlock(MemoryBlock &&other) noexcept
    : data_ptr_{std::exchange(other.data_ptr_, nullptr)}
    , head_ptr_{std::exchange(other.head_ptr_, nullptr)}
    , tail_ptr_{std::exchange(other.tail_ptr_, nullptr)}
    , deleter_{std::move(other.deleter_)} {
}

MemoryBlock &MemoryBlock::operator=(MemoryBlock &&other) noexcept {
    if (this != &other) {
        auto temp = MemoryBlock(std::move(other));
        std::swap(data_ptr_, temp.data_ptr_);
        std::swap(head_ptr_, temp.head_ptr_);
        std::swap(tail_ptr_, temp.tail_ptr_);
        std::swap(deleter_, temp.deleter_);
    }
    return *this;
}

MemoryBlock::~MemoryBlock() {
    if (deleter_ && data_ptr_ != nullptr) {
        deleter_(data_ptr_);
    }
}

void MemoryBlock::resize(size_t size) {
    auto *tail_p = head_ptr_ + size;
    if (tail_p > tail_ptr_) [[unlikely]] {
        throw std::invalid_argument(std::format("Failed to resize memory block of size={} to size={}", this->size(), size));
    }
    tail_ptr_ = tail_p;
}

void MemoryBlock::shift_left(size_t size) {
    auto *head_p = head_ptr_ - size;
    if (head_p < data_ptr_) [[unlikely]] {
        throw std::invalid_argument(std::format("Failed to shift left memory block of size={} by dist={}, available size={}",
                                                this->size(),
                                                size,
                                                tail_ptr_ - data_ptr_));
    }
    head_ptr_ = head_p;
}

void MemoryBlock::shift_right(size_t size) {
    auto *head_p = head_ptr_ + size;
    if (head_p > tail_ptr_) [[unlikely]] {
        throw std::invalid_argument(std::format("Failed to shift right memory block of size={} by dist={}", this->size(), size));
    }
    head_ptr_ = head_p;
}

} // namespace netfilter::memory
