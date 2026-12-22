#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>

namespace netfilter::memory {

class MemoryBlock {
    using Deleter = std::function<void(uint8_t *)>;

    uint8_t *data_ptr_ = nullptr;
    uint8_t *head_ptr_ = data_ptr_;
    uint8_t *tail_ptr_ = head_ptr_;
    Deleter  deleter_;

  public:
    MemoryBlock() = default;

    MemoryBlock(uint8_t *ptr, size_t size, Deleter deleter);

    MemoryBlock(MemoryBlock const &) = delete;
    MemoryBlock(MemoryBlock &&other) noexcept;

    MemoryBlock &operator=(MemoryBlock const &) = delete;
    MemoryBlock &operator=(MemoryBlock &&other) noexcept;

    ~MemoryBlock();

    [[nodiscard]] explicit operator bool() const noexcept {
        return data_ptr_ != nullptr;
    }

    uint8_t *head() const noexcept {
        return head_ptr_;
    }

    uint8_t *tail() const noexcept {
        return tail_ptr_;
    }

    size_t size() const noexcept {
        return static_cast<size_t>(tail_ptr_ - head_ptr_);
    }

    void resize(size_t size);

    void shift_left(size_t size);

    void shift_right(size_t size);
};

} // namespace netfilter::memory
